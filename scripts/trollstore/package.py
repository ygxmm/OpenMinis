#!/usr/bin/env python3
"""Create a locally ad-hoc-signed TrollStore IPA from a CODE_SIGNING_ALLOWED=NO build.

Only source entitlements already declared by this checkout are signed. The main
app's iCloud, ubiquity, and push entitlements are removed; private/JIT grants are
rejected. The input .app is never modified.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

PROJECT_ROOT = Path(__file__).resolve().parents[2]
IOS_ROOT = Path("src/ios")
CODESIGN = "/usr/bin/codesign"
LIPO = "/usr/bin/lipo"
OTOOL = "/usr/bin/otool"
MAIN_GRANTS = frozenset({
    'com.apple.developer.healthkit', 'com.apple.developer.healthkit.access',
    'com.apple.developer.homekit', 'com.apple.developer.kernel.extended-virtual-addressing',
    'com.apple.developer.nfc.readersession.formats', 'com.apple.developer.weatherkit',
})
APP_GROUP_ID = "group.com.openminis.app"
APP_BUNDLE_ID = "com.openminis.app"
EXTENSION_SOURCE_ENTITLEMENTS = {
    "com.openminis.app.ShareExtension": IOS_ROOT / "ShareExtension/ShareExtension.entitlements",
    "com.openminis.app.FileProvider": IOS_ROOT / "FileProvider/FileProvider.entitlements",
    "com.openminis.app.AgentWidget": IOS_ROOT / "AgentWidget/AgentWidget.entitlements",
}
EXPECTED_EXTENSION_IDS = frozenset(EXTENSION_SOURCE_ENTITLEMENTS)
ARTIFACT_NAMES = (
    "Minis-Astra-TrollStore.ipa",
    "SHA256SUMS.txt",
    "package.json",
)
CLOUD_KEY_PREFIXES = (
    "com.apple.developer.icloud",
    "com.apple.developer.ubiquity",
)
CODE_BUNDLE_SUFFIXES = frozenset({".app", ".appex", ".framework", ".bundle", ".xpc", ".plugin"})
MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca",
}


class PackageError(RuntimeError):
    """Input, signing, or output does not satisfy the packaging contract."""


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: bytes = b""
    stderr: bytes = b""


@dataclass(frozen=True)
class Bundle:
    path: Path
    bundle_id: str
    executable: Path
    source_entitlements: Path
    entitlements: dict[str, Any]


@dataclass(frozen=True)
class CodeUnit:
    path: Path
    entitlements: dict[str, Any] | None = None
    bundle_id: str | None = None


def _default_runner(command: Sequence[str]) -> CommandResult:
    try:
        completed = subprocess.run(
            list(command), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            check=False,
        )
    except OSError as exc:
        raise PackageError(f"无法执行 {command[0]}：{exc}") from exc
    return CommandResult(completed.returncode, completed.stdout, completed.stderr)


def _run_checked(command: Sequence[str], runner: Callable[[Sequence[str]], CommandResult]) -> CommandResult:
    result = runner(command)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).decode("utf-8", "replace").strip()
        rendered = " ".join(str(part) for part in command)
        raise PackageError(f"命令失败（退出码 {result.returncode}）：{rendered}" + (f"\n{detail}" if detail else ""))
    return result


def _read_plist(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as stream:
            value = plistlib.load(stream)
    except (OSError, plistlib.InvalidFileException, ValueError) as exc:
        raise PackageError(f"无法读取 plist {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise PackageError(f"plist 根节点必须是 dict：{path}")
    return value


def _write_plist(path: Path, value: Mapping[str, Any]) -> None:
    try:
        with path.open("rb") as stream:
            binary = stream.read(8) == b"bplist00"
        fmt = plistlib.FMT_BINARY if binary else plistlib.FMT_XML
        with path.open("wb") as stream:
            plistlib.dump(dict(value), stream, fmt=fmt, sort_keys=True)
    except (OSError, plistlib.InvalidFileException, ValueError, TypeError) as exc:
        raise PackageError(f"无法写入 plist {path}: {exc}") from exc


def _nested_entitlement_keys(value: Any, prefix: str = "") -> list[str]:
    keys: list[str] = []
    if isinstance(value, Mapping):
        for key, child in value.items():
            name = str(key)
            full = f"{prefix}.{name}" if prefix else name
            keys.append(full)
            keys.extend(_nested_entitlement_keys(child, full))
    elif isinstance(value, (list, tuple)):
        for child in value:
            keys.extend(_nested_entitlement_keys(child, prefix))
    return keys


def _is_forbidden_entitlement_key(key: str) -> bool:
    lowered = key.lower()
    return (
        lowered.startswith("com.apple.private.")
        or ".private." in lowered
        or "jit" in lowered or lowered == "dynamic-codesigning"
        or lowered == "com.apple.security.cs.allow-unsigned-executable-memory"
    )


def _sanitize_entitlements(source: Mapping[str, Any], label: str) -> dict[str, Any]:
    if not isinstance(source, Mapping):
        raise PackageError(f"{label} entitlements 必须是字典")
    forbidden = sorted({key for key in _nested_entitlement_keys(source) if _is_forbidden_entitlement_key(key)})
    if forbidden:
        raise PackageError(f"{label} 源 entitlements 含禁止的私有/JIT 权限：{', '.join(forbidden)}")
    cleaned = dict(source)
    for key in list(cleaned):
        lowered = str(key).lower()
        if key == "aps-environment" or any(lowered.startswith(prefix) for prefix in CLOUD_KEY_PREFIXES):
            cleaned.pop(key)
    group_key = 'com.apple.security.application-groups'
    allowed = {group_key}
    if label == APP_BUNDLE_ID:
        allowed.update(MAIN_GRANTS)
    unknown = sorted(set(cleaned) - allowed)
    if unknown:
        raise PackageError(f"{label} contains unreviewed entitlements: {unknown}")
    groups = cleaned.get(group_key)
    if not isinstance(groups, list) or groups != [APP_GROUP_ID]:
        raise PackageError(
            f"{label} 必须且只能声明 App Group {APP_GROUP_ID!r}；实际为 {groups!r}"
        )
    return cleaned


def _source_entitlements(root: Path, bundle_id: str) -> tuple[Path, dict[str, Any]]:
    if bundle_id == APP_BUNDLE_ID:
        relative = IOS_ROOT / "Minis.entitlements"
    else:
        relative = EXTENSION_SOURCE_ENTITLEMENTS.get(bundle_id)
    if relative is None:
        raise PackageError(f"没有获准的源 entitlements 对应 bundle ID：{bundle_id}")
    path = root / relative
    if path.is_symlink() or not path.is_file() or path.resolve() != root / relative:
        raise PackageError(f"缺少工程源 entitlements 文件：{path}")
    raw = _read_plist(path)
    return path, _sanitize_entitlements(raw, bundle_id)


def _inside(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _check_tree_safety(app: Path) -> None:
    root = app.resolve(strict=True)
    for current, dirs, files in os.walk(app, followlinks=False):
        base = Path(current)
        for name in list(dirs) + files:
            item = base / name
            try:
                info = item.lstat()
            except OSError as exc:
                raise PackageError(f"无法检查 app 内容 {item}: {exc}") from exc
            if stat.S_ISLNK(info.st_mode):
                try:
                    target = item.resolve(strict=True)
                except (OSError, RuntimeError) as exc:
                    raise PackageError(f"断开的或无效 symlink：{item}") from exc
                if not _inside(target, root):
                    raise PackageError(f"symlink 指向 app 外部，拒绝打包：{item} -> {target}")
                if name in dirs:
                    dirs.remove(name)
                continue
            if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
                raise PackageError(f"app 中含不支持的文件类型：{item}")
            mode = stat.S_IMODE(info.st_mode)
            if mode & (stat.S_ISUID | stat.S_ISGID):
                raise PackageError(f"set-id file: {item}")
            if mode & (stat.S_IWGRP | stat.S_IWOTH):
                item.chmod(mode & ~0o022)


def _validate_bundle(app: Path, path: Path, expected_id: str, project_root: Path) -> Bundle:
    plist_path = path / "Info.plist"
    info = _read_plist(plist_path)
    actual_id = info.get("CFBundleIdentifier")
    if actual_id != expected_id:
        raise PackageError(f"bundle ID 不匹配：{path} 应为 {expected_id!r}，实际为 {actual_id!r}")
    executable_name = info.get("CFBundleExecutable")
    if not isinstance(executable_name, str) or not executable_name or Path(executable_name).name != executable_name:
        raise PackageError(f"CFBundleExecutable 缺失或非法：{path}")
    executable = path / executable_name
    if (path.is_symlink() or plist_path.is_symlink() or executable.is_symlink()
            or not executable.is_file() or not executable.stat().st_mode & stat.S_IXUSR):
        raise PackageError(f"Invalid bundle executable or metadata: {executable}")
    if not _inside(executable.resolve(strict=True), app.resolve(strict=True)):
        raise PackageError(f"bundle executable 指向 app 外部：{executable}")
    source_path, entitlements = _source_entitlements(project_root, expected_id)
    return Bundle(path, expected_id, executable, source_path, entitlements)


def _discover_bundles(app: Path, project_root: Path) -> tuple[Bundle, list[Bundle]]:
    main = _validate_bundle(app, app, APP_BUNDLE_ID, project_root)
    plugins = app / "PlugIns"
    if not plugins.is_dir():
        raise PackageError(f"缺少 PlugIns 目录：{plugins}")
    extensions = sorted(
        (p for p in plugins.iterdir() if p.is_dir() and p.suffix == ".appex"),
        key=lambda p: p.name,
    )
    if len(extensions) != 3:
        raise PackageError(f"PlugIns 必须恰有 3 个 .appex 扩展，实际为 {len(extensions)}")
    found: list[Bundle] = []
    for path in extensions:
        info = _read_plist(path / "Info.plist")
        bundle_id = info.get("CFBundleIdentifier")
        if not isinstance(bundle_id, str) or bundle_id not in EXPECTED_EXTENSION_IDS:
            raise PackageError(f"发现非预期扩展 bundle ID：{bundle_id!r} ({path})")
        found.append(_validate_bundle(app, path, bundle_id, project_root))
    ids = [item.bundle_id for item in found]
    if set(ids) != EXPECTED_EXTENSION_IDS or len(set(ids)) != 3:
        raise PackageError(f"扩展 bundle ID 必须恰为预期三项：{sorted(ids)}")
    # _validate_bundle uses the injectable root only; bind the explicit root for this call.
    return main, found


def _macho_files(app: Path) -> list[Path]:
    result: list[Path] = []
    for current, dirs, files in os.walk(app, followlinks=False):
        dirs[:] = sorted(name for name in dirs if not (Path(current) / name).is_symlink())
        for name in sorted(files):
            path = Path(current) / name
            if path.is_symlink() or not path.is_file():
                continue
            try:
                with path.open("rb") as stream:
                    magic = stream.read(4)
            except OSError as exc:
                raise PackageError(f"无法读取文件头 {path}: {exc}") from exc
            if magic in MACHO_MAGICS:
                result.append(path)
    return result


def _check_arm64(app: Path, runner: Callable[[Sequence[str]], CommandResult],
                 executables: Sequence[Path] = ()) -> list[Path]:
    binaries = _macho_files(app)
    if not binaries or not set(executables).issubset(binaries):
        raise PackageError("Missing target Mach-O executable")
    for binary in binaries:
        result = _run_checked([LIPO, "-archs", str(binary)], runner)
        if result.stdout.split() != [b'arm64']:
            raise PackageError(f"Expected an arm64-only device binary: {binary}")
        # CPU alone cannot distinguish an Apple Silicon simulator from an iPhone.
        raw = _run_checked([OTOOL, '-arch', 'arm64', '-hv', '-l', str(binary)], runner)
        headers = raw.stdout.decode('utf-8', 'replace')
        platforms = re.findall(r'(?m)^\s*platform\s+(\S+)', headers)
        if 'LC_BUILD_VERSION' in headers:
            is_ios = len(platforms) == 1 and platforms[0].upper() in ('IOS', '2')
        else:
            is_ios = 'LC_VERSION_MIN_IPHONEOS' in headers
        if not is_ios:
            raise PackageError(f"Expected an iOS device platform: {binary}")
        # otool -hv labels the Mach header filetype EXECUTE, DYLIB or BUNDLE.
        header = headers.split('Load command', 1)[0]
        kinds = re.findall(r'(?m)^\s*MH_MAGIC_64\s+ARM64\s+\S+\s+\S+\s+(\S+)', header)
        if len(kinds) != 1 or kinds[0] not in ('EXECUTE', 'DYLIB', 'BUNDLE'):
            raise PackageError(f"Invalid Mach-O file type: {binary}")
        if binary in executables and kinds[0] != 'EXECUTE':
            raise PackageError(f"Expected MH_EXECUTE for {binary}")
        if (binary.suffix == '.dylib' or binary.parent.suffix == '.framework') and kinds[0] != 'DYLIB':
            raise PackageError(f"Expected MH_DYLIB for {binary}")
    return binaries


def _code_units(app: Path, bundles: Sequence[Bundle], binaries: Sequence[Path]) -> list[CodeUnit]:
    units: dict[Path, CodeUnit] = {}
    bundle_execs = {bundle.executable.resolve() for bundle in bundles}
    for current, dirs, files in os.walk(app, followlinks=False):
        base = Path(current)
        for name in list(dirs):
            path = base / name
            if path.is_symlink():
                dirs.remove(name)
                continue
            if path.suffix in CODE_BUNDLE_SUFFIXES and path != app:
                if path.suffix == ".bundle" and (not (path / "Info.plist").exists() or
                        not _read_plist(path / "Info.plist").get("CFBundleExecutable")):
                    continue
                plist = path / "Info.plist"
                if plist.is_file():
                    executable = _read_plist(plist).get("CFBundleExecutable")
                    if executable:
                        framework_binary = path / executable
                        if framework_binary.is_symlink() or framework_binary not in binaries:
                            raise PackageError(f'Invalid nested bundle executable: {framework_binary}')
                        bundle_execs.add(framework_binary.resolve())
                units[path] = CodeUnit(path)
        for name in files:
            path = base / name
            if path.is_symlink():
                continue
            if path.suffix == ".dylib":
                units[path] = CodeUnit(path)
    for binary in binaries:
        if binary.resolve() not in bundle_execs and binary.suffix != ".dylib":
            units[binary] = CodeUnit(binary)
    for bundle in bundles:
        units[bundle.path] = CodeUnit(bundle.path, bundle.entitlements, bundle.bundle_id)
    units[app] = CodeUnit(app, next(item.entitlements for item in bundles if item.bundle_id == APP_BUNDLE_ID), APP_BUNDLE_ID)
    return sorted(
        units.values(),
        key=lambda unit: (len(unit.path.relative_to(app).parts), str(unit.path)),
        reverse=True,
    )


def _commit_value(root: Path, supplied: str | None = None) -> str:
    value = supplied if supplied is not None else os.environ.get("GITHUB_SHA", "").strip()
    if not value:
        result = _default_runner(["git", "-C", str(root), "rev-parse", "HEAD"])
        if result.returncode != 0:
            raise PackageError("未设置 GITHUB_SHA，且无法从工程 git HEAD 取得 source commit")
        value = result.stdout.decode("ascii", "replace").strip()
    if not re.fullmatch(r"(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})", value):
        raise PackageError('Expected a full source commit ID')
    if supplied is None:
        head = _run_checked(['git', '-C', str(root), 'rev-parse', 'HEAD'], _default_runner)
        if head.stdout.decode().strip() != value.lower():
            raise PackageError('Build revision differs from checkout HEAD')
    return value.lower()


def _check_output_dir(output: Path) -> None:
    if not output.is_dir():
        raise PackageError(f"输出目录必须已存在：{output}")
    for name in ARTIFACT_NAMES:
        if (output / name).exists() or (output / name).is_symlink():
            raise PackageError(f"拒绝覆盖已有产物：{output / name}")
    existing_ipas = [p.name for p in output.iterdir() if p.suffix.lower() == ".ipa"]
    if existing_ipas:
        raise PackageError(f"输出目录中已有 IPA，拒绝产生含糊的重复包：{', '.join(sorted(existing_ipas))}")


def _write_entitlements(path: Path, entitlements: Mapping[str, Any]) -> None:
    with path.open("wb") as stream:
        plistlib.dump(dict(entitlements), stream, fmt=plistlib.FMT_XML, sort_keys=True)


def _sign_and_verify(
    units: Sequence[CodeUnit], work: Path,
    runner: Callable[[Sequence[str]], CommandResult],
) -> None:
    entitlements_dir = work / "signing-entitlements"
    entitlements_dir.mkdir()
    for index, unit in enumerate(units):
        command = [CODESIGN, "--force", "--sign", "-", "--timestamp=none"]
        if unit.entitlements is not None:
            entitlement_file = entitlements_dir / f"{index:02d}.plist"
            _write_entitlements(entitlement_file, unit.entitlements)
            command += ["--entitlements", str(entitlement_file)]
        command.append(str(unit.path))
        _run_checked(command, runner)
    for unit in units:
        _run_checked([CODESIGN, "--verify", "--strict", "--verbose=2", str(unit.path)], runner)
        display = _run_checked([CODESIGN, "--display", "--verbose=4", str(unit.path)], runner)
        details = (display.stdout + b"\n" + display.stderr).decode("utf-8", "replace")
        if not re.search(r"(?m)^Signature=adhoc\s*$", details):
            raise PackageError(f"签名不是 ad-hoc：{unit.path}")
        if unit.entitlements is not None:
            result = _run_checked([CODESIGN, "--display", "--entitlements", ":-", str(unit.path)], runner)
            actual = _decode_entitlements(result.stdout, result.stderr, unit.path)
            if actual != unit.entitlements:
                raise PackageError(f"签名后 entitlements 与批准的源配置不一致：{unit.path}")
            _assert_safe_signed_entitlements(actual, unit.path)


def _decode_entitlements(stdout: bytes, stderr: bytes, path: Path) -> dict[str, Any]:
    for output in (stdout, stderr):
        candidates = [output]
        start, end = output.find(b"<?xml"), output.find(b"</plist>")
        if start >= 0 and end >= 0:
            candidates.insert(0, output[start:end + len(b"</plist>")])
        for candidate in candidates:
            try:
                value = plistlib.loads(candidate.strip())
            except (plistlib.InvalidFileException, ValueError, TypeError):
                continue
            if isinstance(value, dict):
                return value
    raise PackageError(f"无法读取签名中的 entitlements：{path}")


def _assert_safe_signed_entitlements(entitlements: Mapping[str, Any], path: Path) -> None:
    keys = _nested_entitlement_keys(entitlements)
    forbidden = sorted({key for key in keys if _is_forbidden_entitlement_key(key)})
    cloud = sorted(
        key for key in entitlements
        if key == "aps-environment" or any(str(key).lower().startswith(prefix) for prefix in CLOUD_KEY_PREFIXES)
    )
    if forbidden or cloud:
        raise PackageError(f"签名结果含禁止权限 {forbidden + cloud}：{path}")
    groups = entitlements.get("com.apple.security.application-groups")
    if groups != [APP_GROUP_ID]:
        raise PackageError(f"签名结果 App Group 不正确：{path}")


def _zip_app(app: Path, ipa: Path) -> None:
    with zipfile.ZipFile(ipa, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6, allowZip64=True) as archive:
        app_arc = "Payload/Minis.app"
        for current, dirs, files in os.walk(app, topdown=True, followlinks=False):
            base = Path(current)
            dirs.sort()
            files.sort()
            rel_dir = base.relative_to(app)
            arc_dir = app_arc if str(rel_dir) == "." else f"{app_arc}/{rel_dir.as_posix()}"
            for name in list(dirs):
                item = base / name
                arcname = f"{arc_dir}/{name}"
                if item.is_symlink():
                    info = item.lstat()
                    zi = zipfile.ZipInfo(arcname)
                    zi.create_system = 3
                    zi.external_attr = (stat.S_IFLNK | stat.S_IMODE(info.st_mode)) << 16
                    archive.writestr(zi, os.readlink(item).encode("utf-8"), compress_type=zipfile.ZIP_STORED)
                    dirs.remove(name)
                else:
                    info = item.stat()
                    zi = zipfile.ZipInfo(arcname + "/")
                    zi.create_system = 3
                    zi.external_attr = (stat.S_IFDIR | stat.S_IMODE(info.st_mode)) << 16
                    archive.writestr(zi, b"", compress_type=zipfile.ZIP_STORED)
            for name in files:
                item = base / name
                arcname = f"{arc_dir}/{name}"
                info = item.lstat()
                zi = zipfile.ZipInfo(arcname)
                zi.create_system = 3
                if stat.S_ISLNK(info.st_mode):
                    zi.external_attr = (stat.S_IFLNK | stat.S_IMODE(info.st_mode)) << 16
                    archive.writestr(zi, os.readlink(item).encode("utf-8"), compress_type=zipfile.ZIP_STORED)
                else:
                    zi.external_attr = (stat.S_IFREG | stat.S_IMODE(info.st_mode)) << 16
                    with item.open("rb") as stream:
                        archive.writestr(zi, stream.read(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)


def _tree_entries(app: Path) -> dict[str, tuple[int, str]]:
    """Capture the paths, modes and bytes used by the bundle and the IPA."""
    entries = {}
    def fail(error: OSError) -> None:
        raise error
    for current, dirs, files in os.walk(app, onerror=fail, followlinks=False):
        for name in dirs + files:
            item = Path(current) / name
            rel = item.relative_to(app).as_posix()
            mode = item.lstat().st_mode
            if stat.S_ISLNK(mode):
                digest = hashlib.sha256(os.readlink(item).encode()).hexdigest()
            elif stat.S_ISDIR(mode):
                rel += '/'
                digest = hashlib.sha256(b'').hexdigest()
            elif stat.S_ISREG(mode):
                digest = _sha256(item)
            else:
                raise PackageError(f'Unsupported bundle entry: {rel}')
            entries[rel] = (mode, digest)
    return entries


def tree_digest(app: Path) -> str:
    return hashlib.sha256(json.dumps(_tree_entries(app), sort_keys=True).encode()).hexdigest()


def _validate_ipa(ipa: Path, expected_entitlements: Mapping[str, Mapping[str, Any]],
                  entries: Mapping[str, tuple[int, str]], commit: str) -> None:
    try:
        with zipfile.ZipFile(ipa, "r") as archive:
            names = archive.namelist()
            if len(names) != len(set(names)):
                raise PackageError("IPA 中存在重复 ZIP 路径")
            prefix = 'Payload/Minis.app/'
            if set(names) != {prefix + rel for rel in entries}:
                raise PackageError('IPA members do not match the signed staging tree')
            for name in names:
                path = Path(name)
                if path.is_absolute() or ".." in path.parts or not (name == "Payload/" or name.startswith("Payload/Minis.app/")):
                    raise PackageError(f"IPA 含 app 之外或不安全的路径：{name}")
                mode = archive.getinfo(name).external_attr >> 16
                if not stat.S_ISLNK(mode) and mode & (stat.S_ISUID | stat.S_ISGID | stat.S_IWGRP | stat.S_IWOTH):
                    raise PackageError(f"IPA ZIP 项权限不安全：{name} ({mode:o})")
                # Reading every member also performs zipfile's CRC check.
                digest = hashlib.sha256()
                with archive.open(name) as stream:
                    for block in iter(lambda: stream.read(1024 * 1024), b''):
                        digest.update(block)
                if (mode, digest.hexdigest()) != entries[name[len(prefix):]]:
                    raise PackageError(f'IPA member differs from signed tree: {name}')
            info = plistlib.loads(archive.read("Payload/Minis.app/Info.plist"))
            expected_metadata = {
                "MinisSigningProfile": "trollstore",
                "MinisAppGroupID": APP_GROUP_ID,
            }
            if info.get("CFBundleIdentifier") != APP_BUNDLE_ID:
                raise PackageError("IPA 主 app bundle ID 校验失败")
            if any(info.get(key) != value for key, value in expected_metadata.items()):
                raise PackageError("IPA 主 app 签名前 metadata 校验失败")
            if info.get('MinisSourceCommit') != commit:
                raise PackageError('IPA source commit mismatch')
            plugin_prefix = "Payload/Minis.app/PlugIns/"
            plugin_ids = []
            for name in names:
                if name.startswith(plugin_prefix) and name.endswith(".appex/Info.plist"):
                    bundle = plistlib.loads(archive.read(name))
                    plugin_ids.append(bundle.get("CFBundleIdentifier"))
            if len(plugin_ids) != 3 or set(plugin_ids) != EXPECTED_EXTENSION_IDS:
                raise PackageError(f"IPA 扩展结构/标识不符：{plugin_ids}")
            for bundle_id, entitlement_dict in expected_entitlements.items():
                _assert_safe_signed_entitlements(entitlement_dict, Path(bundle_id))
                if entitlement_dict.get("com.apple.security.application-groups") != [APP_GROUP_ID]:
                    raise PackageError(f"IPA 准备签名权限缺少 App Group：{bundle_id}")
    except (OSError, zipfile.BadZipFile, KeyError, plistlib.InvalidFileException) as exc:
        raise PackageError(f"IPA 结构校验失败：{exc}") from exc


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _publish_files(temp_files: Mapping[Path, Path]) -> None:
    created: list[Path] = []
    try:
        for source, destination in temp_files.items():
            # Same-directory hard links publish atomically and never replace an existing file.
            os.link(source, destination)
            created.append(destination)
    except OSError as exc:
        for path in reversed(created):
            try:
                path.unlink()
            except OSError:
                pass
        raise PackageError(f"无法安全发布产物（未覆盖既有文件）：{exc}") from exc


def create_package(
    app_dir: str | Path,
    output_dir: str | Path,
    *,
    project_root: str | Path | None = None,
    source_commit: str | None = None,
    build_receipt: str | Path | None = None,
    runner: Callable[[Sequence[str]], CommandResult] = _default_runner,
) -> dict[str, Any]:
    source = Path(app_dir)
    if source.name != "Minis.app" or not source.is_dir():
        raise PackageError(f"第一个参数必须是已构建的 Minis.app 目录：{source}")
    source = source.resolve(strict=True)
    output = Path(output_dir).resolve(strict=True)
    if not output.is_dir():
        raise PackageError(f"输出目录必须已存在：{output}")
    if _inside(output, source):
        raise PackageError("输出目录不能位于输入 Minis.app 内")
    _check_output_dir(output)
    root = Path(project_root).resolve(strict=True) if project_root is not None else PROJECT_ROOT
    commit = _commit_value(root, source_commit)
    published = [output / name for name in ARTIFACT_NAMES]
    with tempfile.TemporaryDirectory(prefix=".trollstore-package-", dir=output) as temp_name:
        work = Path(temp_name)
        payload = work / "Payload"
        payload.mkdir()
        staged_app = payload / "Minis.app"
        try:
            shutil.copytree(source, staged_app, symlinks=True, copy_function=shutil.copy2)
        except OSError as exc:
            raise PackageError(f"无法复制输入 app 到隔离 staging：{exc}") from exc
        receipt = None
        if build_receipt is not None:
            try:
                receipt = json.loads(Path(build_receipt).read_text(encoding='utf-8'))
            except ValueError as exc:
                raise PackageError('Invalid build receipt') from exc
            version = _read_plist(staged_app / 'Info.plist').get('CFBundleVersion')
            marketing_version = _read_plist(staged_app / 'Info.plist').get('CFBundleShortVersionString')
            if (not isinstance(receipt, dict) or receipt.get('source_commit') != commit
                    or not version or receipt.get('build_number') != version
                    or receipt.get('marketing_version') != marketing_version
                    or not marketing_version
                    or version != os.environ.get('GITHUB_RUN_NUMBER', version)
                    or receipt.get('unsigned_tree_sha256') != tree_digest(staged_app)):
                raise PackageError('Build receipt does not match this app, revision or run')
        elif source_commit is None and os.environ.get('GITHUB_ACTIONS') == 'true':
            raise PackageError('CI requires a build receipt')
        _check_tree_safety(staged_app)

        main, extensions = _discover_bundles(staged_app, root)
        for bundle in extensions:
            path = bundle.path / "Info.plist"
            metadata = _read_plist(path)
            metadata["MinisAppGroupID"] = APP_GROUP_ID
            _write_plist(path, metadata)
        bundles = [main, *extensions]
        expected_entitlements = {item.bundle_id: item.entitlements for item in bundles}
        info = _read_plist(staged_app / "Info.plist")
        info["MinisSigningProfile"] = "trollstore"
        info["MinisSourceCommit"] = commit
        info["MinisAppGroupID"] = APP_GROUP_ID
        _write_plist(staged_app / "Info.plist", info)
        _check_tree_safety(staged_app)

        binaries = _check_arm64(staged_app, runner, [b.executable for b in bundles])
        units = _code_units(staged_app, bundles, binaries)
        _sign_and_verify(units, work, runner)
        _run_checked([CODESIGN, "--verify", "--deep", "--strict", str(staged_app)], runner)

        ipa_temp = work / ARTIFACT_NAMES[0]
        entries = _tree_entries(staged_app)
        _zip_app(staged_app, ipa_temp)
        _validate_ipa(ipa_temp, expected_entitlements, entries, commit)
        ipa_hash = _sha256(ipa_temp)
        manifest = {
            "schema_version": 1,
            "app_version": {"marketing": info.get("CFBundleShortVersionString"), "build": info.get("CFBundleVersion")},
            "build_receipt": receipt,
            "source_attribution": "build-receipt" if receipt else "packaging-checkout-only",
            "artifact": ARTIFACT_NAMES[0],
            "format": "iOS IPA (Payload/Minis.app)",
            "source_commit": commit,
            "bundle_id": APP_BUNDLE_ID,
            "architecture": "arm64",
            "signing": {
                "profile": "trollstore",
                "identity": "- (ad-hoc)",
                "timestamp": "none",
                "verified_code_units": len(units),
            },
            "app_group_id": APP_GROUP_ID,
            "extensions": sorted(EXPECTED_EXTENSION_IDS),
            "entitlements_by_bundle_id": expected_entitlements,
            "sha256": ipa_hash,
        }
        json_temp = work / ARTIFACT_NAMES[2]
        _write_json(json_temp, manifest)
        sums_temp = work / ARTIFACT_NAMES[1]
        sums = f"{ipa_hash}  {ARTIFACT_NAMES[0]}\n{_sha256(json_temp)}  {ARTIFACT_NAMES[2]}\n"
        sums_temp.write_text(sums, encoding="ascii")
        _publish_files({
            ipa_temp: published[0],
            sums_temp: published[1],
            json_temp: published[2],
        })
    return manifest


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="为 CODE_SIGNING_ALLOWED=NO 的 Minis.app 生成 TrollStore ad-hoc IPA；不修改输入 .app。"
    )
    parser.add_argument("app_dir", help="已构建的 Minis.app 目录")
    parser.add_argument("output_dir", help="已存在的输出目录")
    parser.add_argument('--build-receipt', help='Unsigned app build receipt, required in CI')
    args = parser.parse_args(argv)
    try:
        manifest = create_package(args.app_dir, args.output_dir, build_receipt=args.build_receipt)
    except (PackageError, OSError) as exc:
        print(f"package: error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
