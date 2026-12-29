"""Report systemd services which use keyrings.efile. Nothing is changed.

Only reads files. In particular, Python interpreters and scripts used by services are never run,
because they may be writable by users other than root.
"""
import argparse
import ast
import os
import pwd
import re
import shlex
import stat
import subprocess
import sys
import warnings
from collections import deque
from dataclasses import dataclass, field, replace
from functools import lru_cache
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional, Set, Tuple

from keyrings_efile_cli.cli_util import is_root, safe_text

# results, most significant last
NO, UNKNOWN, INSTALLED, USES = range(4)
LABELS = {NO: 'no', UNKNOWN: 'unknown', INSTALLED: 'installed', USES: 'USES'}

_EFILE = re.compile(r'keyrings[._-]efile', re.IGNORECASE)
_DIST = re.compile(r'keyrings[._]efile(?:-([^-]+))?(?:-py[\d.]+)?\.(?:dist|egg)-info', re.IGNORECASE)
_PYTHON = re.compile(r'python(\d+(\.\d+)?)?')
_MODULE_ARG = re.compile(r'([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)(?::[\w.()]+)?')
_SHELLS = {'sh', 'bash', 'dash', 'ksh', 'zsh'}
_CONTAINERS = {'docker', 'podman', 'apptainer', 'singularity', 'systemd-nspawn'}
# systemd default
_PATH = ['/usr/local/sbin', '/usr/local/bin', '/usr/sbin', '/usr/bin', '/sbin', '/bin']
_EXEC_PROPERTIES = ['ExecCondition', 'ExecStartPre', 'ExecStart', 'ExecStartPost', 'ExecReload', 'ExecStop',
                    'ExecStopPost']
_PROPERTIES = _EXEC_PROPERTIES + ['Id', 'LoadState', 'ActiveState', 'User', 'WorkingDirectory', 'Environment',
                                  'RootDirectory', 'RootImage']
_MAX_SIZE = 4 * 1024 * 1024
_MAX_MODULES = 5000
_MAX_DEPTH = 8
# shell commands whose arguments aren't run
_NOT_RUN = {'[', '[[', 'test', 'echo', 'printf'}

Finding = Tuple[int, str]


@dataclass
class Context:
    """Conditions a command runs in"""
    workdir : str = '/'
    path : List[str] = field(default_factory=lambda: list(_PATH))
    pythonpath : List[str] = field(default_factory=list)
    home : Optional[str] = None
    depth : int = 0
    # scripts already checked, shared by contexts derived from this one
    seen : Set[str] = field(default_factory=set)

    def absolute(self, name: str) -> str:
        return os.path.normpath(os.path.join(self.workdir, name))

    def which(self, name: str) -> Optional[str]:
        """locate program"""
        candidates = [self.absolute(name)] if '/' in name else [os.path.join(d, name) for d in self.path]
        return next((c for c in candidates if os.path.isfile(c)), None)


@lru_cache(maxsize=None)
def read_file(path: str) -> Optional[bytes]:
    """Return content of regular file, or None. Doesn't block on FIFOs or devices"""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY)
    except (OSError, ValueError):
        return None
    try:
        with os.fdopen(fd, 'rb') as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode):
                return None
            return f.read(_MAX_SIZE)
    except OSError:
        return None


def read_text(path) -> str:
    return (read_file(str(path)) or b'').decode(errors='replace')


# --- Python environments

def _add_pth(directories: Iterable[Path]) -> List[str]:
    """Return existing directories and those added by .pth files"""
    result : List[str] = []
    for d in directories:
        # os.path functions return False, rather than raise, if NFS server denies access to root
        if not os.path.isdir(d) or str(d) in result:
            continue
        result.append(str(d))
        for pth in sorted(d.glob('*.pth')):
            for line in read_text(pth).splitlines():
                line = line.strip()
                if line and not line.startswith(('#', 'import ', 'import\t')):
                    extra = os.path.normpath(d / line)
                    if os.path.isdir(extra) and extra not in result:
                        result.append(extra)
    return result


def site_directories(python: str, home: Optional[str]) -> List[str]:
    """Return directories interpreter imports installed packages from"""
    found : List[Path] = []
    path = Path(python)
    for _ in range(20):
        prefix = path.parent.parent
        cfg = prefix / 'pyvenv.cfg'
        if os.path.isfile(cfg):
            found += [*prefix.glob('lib/python*/site-packages'), *prefix.glob('lib64/python*/site-packages')]
            if not re.search(r'^\s*include-system-site-packages\s*=\s*true', read_text(cfg), re.I | re.M):
                return _add_pth(found)
        if not os.path.islink(path):
            break
        path = Path(os.path.normpath(path.parent / os.readlink(path)))
    path = Path(os.path.realpath(path))
    prefix = path.parent.parent
    version = re.fullmatch(r'python(\d+\.\d+)', path.name)
    name = f'python{version.group(1)}' if version else 'python3*'
    for lib in ('lib', 'lib64', 'local/lib', 'local/lib64'):
        found += [*prefix.glob(f'{lib}/{name}/site-packages'), *prefix.glob(f'{lib}/{name}/dist-packages')]
    found.append(prefix / 'lib/python3/dist-packages')
    if home:
        found += Path(home).glob(f'.local/lib/{name}/site-packages')
    return _add_pth(found)


def installed_version(directories: Iterable[str]) -> Optional[str]:
    """Return version of keyrings.efile, or None if not installed"""
    for d in directories:
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for name in names:
            match = _DIST.fullmatch(name)
            if match:
                return match.group(1) or 'unknown version'
        if os.path.isdir(os.path.join(d, 'keyrings', 'efile')):
            return 'unknown version'
    return None


# --- Python imports

@lru_cache(maxsize=None)
def _imports(path: str) -> Tuple[Tuple[int, str], ...]:
    """Return (relative level, module) for imports anywhere in file"""
    result = []
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            tree = ast.parse(read_file(path) or b'')
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                result += [(0, alias.name) for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ''
                if module:
                    result.append((node.level, module))
                # imported name could be a module
                result += [(node.level, f"{module}.{alias.name}".lstrip('.')) for alias in node.names
                           if alias.name != '*']
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        pass
    return tuple(dict.fromkeys(result))


def _module_files(name: str, roots: Iterable[str]) -> Iterator[str]:
    """Yield files run by importing module, including parent packages"""
    parts = name.split('.')
    for root in roots:
        files = []
        for i in range(1, len(parts) + 1):
            base = os.path.join(root, *parts[:i])
            for candidate in (os.path.join(base, '__init__.py'), f"{base}.py"):
                if os.path.isfile(candidate):
                    files.append(candidate)
                    break
        if files or os.path.isdir(os.path.join(root, parts[0])):
            yield from files
            if files:
                return


def find_keyring_import(start: Iterable[str], roots: List[str]) -> Tuple[Optional[List[str]], bool]:
    """Follow imports from files, looking for keyring.
    @return list of files leading to import, or None, and whether search was complete"""
    parents : Dict[str, Optional[str]] = {path: None for path in start}
    queue = deque(parents)
    while queue:
        path = queue.popleft()
        for level, name in _imports(path):
            if level == 0:
                top = name.split('.')[0]
                if top == 'keyring' or name.startswith('keyrings.efile'):
                    chain = []
                    current : Optional[str] = path
                    while current is not None:
                        chain.append(current)
                        current = parents[current]
                    return chain[::-1], True
                if top in sys.stdlib_module_names:
                    continue
                search = roots
            else:
                directory = os.path.dirname(path)
                for _ in range(level - 1):
                    directory = os.path.dirname(directory)
                search = [directory]
            for file in _module_files(name, search):
                if file not in parents:
                    if len(parents) >= _MAX_MODULES:
                        return None, False
                    parents[file] = path
                    queue.append(file)
    return None, True


# --- commands

def _check_python(python: str, args: List[str], ctx: Context) -> List[Finding]:
    """Check command run by Python. args are interpreter's arguments"""
    script = module = None
    remaining = list(args)
    while remaining:
        arg = remaining.pop(0)
        if arg == '-m' and remaining:
            module = remaining.pop(0)
            break
        if arg.startswith('-m') and len(arg) > 2:
            module = arg[2:]
            break
        if arg in ('-W', '-X') and remaining:
            remaining.pop(0)
        elif arg == '-' or re.fullmatch(r'-[A-Za-z]*c', arg):
            return [(UNKNOWN, f"{python} runs code from command line or input")]
        elif not arg.startswith('-'):
            script = ctx.absolute(arg)
            break
    if script is None and module is None:
        return []

    sites = site_directories(python, ctx.home)
    roots = [os.path.dirname(os.path.realpath(script)) if script else ctx.workdir, *ctx.pythonpath, *sites]
    if script:
        start = [script]
        if os.path.isdir(script):
            roots.insert(0, script)
            start = [os.path.join(script, '__main__.py')]
        if read_file(start[0]) is None:
            return [(UNKNOWN, f"unable to read {start[0]}")]
    else:
        start = [*_module_files(module, roots), *_module_files(f"{module}.__main__", roots)]
        if not start:
            return [(UNKNOWN, f"module {module} not found for {python}")]
    # arguments of gunicorn, uvicorn, celery, etc. may be modules
    for arg in remaining:
        match = _MODULE_ARG.fullmatch(arg.rpartition('=')[2])
        if match and match.group(1).split('.')[0] not in sys.stdlib_module_names:
            start += _module_files(match.group(1), [ctx.workdir, *roots])
    roots.append(ctx.workdir)

    version = installed_version([*sites, *ctx.pythonpath])
    description = f"keyrings.efile {version}" if version else "keyrings.efile not found in environment"
    for path in start:
        if _EFILE.search(read_text(path)):
            return [(USES, f"{path} refers to keyrings.efile ({description}, {python})")]
    if version is None:
        if ctx.home and os.path.isdir(ctx.home) and not os.access(ctx.home, os.X_OK):
            return [(UNKNOWN, f"packages in {ctx.home} not checked, directory is not accessible by root")]
        return []
    chain, complete = find_keyring_import(start, roots)
    if chain:
        return [(USES, f"{' -> '.join(chain)} imports keyring ({description}, {python})")]
    detail = "no import of keyring found" if complete else "too many modules to check all imports"
    return [(INSTALLED, f"{description} available to {python}, {detail} from {start[0]}")]


def _check_uv(args: List[str], ctx: Context) -> List[Finding]:
    """Check command run by uv"""
    if 'run' not in args:
        return []
    args = args[args.index('run') + 1:]
    project = ctx.workdir
    is_script = False
    while args and args[0].startswith('-'):
        option, _, value = args.pop(0).partition('=')
        if option in ('--script', '-s'):
            is_script = True
        elif option in ('--project', '--directory', '--with', '--with-editable', '--with-requirements', '--python',
                        '-p', '--extra', '--group', '--env-file', '--index', '--index-url', '--cache-dir',
                        '--package', '--config-file', '-w'):
            if not value and args:
                value = args.pop(0)
            if option in ('--project', '--directory'):
                project = ctx.absolute(value)
            if option == '--directory':
                ctx = replace(ctx, workdir=project)
    if not args:
        return []
    script = ctx.absolute(args[0])
    is_script = is_script or args[0].endswith('.py')
    if is_script:
        text = read_text(script)
        if not text:
            return [(UNKNOWN, f"unable to read {script}")]
        if _EFILE.search(text):
            return [(USES, f"{script} refers to keyrings.efile (run by uv)")]
        if re.search(r'^# /// script\s*$', text, re.M):
            return []  # has its own environment, which doesn't include keyrings.efile
    # use environment of project, or closest parent
    for directory in (Path(project), *Path(project).parents):
        python = directory / '.venv/bin/python'
        if os.path.exists(python):
            if is_script:
                return _check_python(str(python), args, ctx)
            if _PYTHON.fullmatch(args[0]):
                return _check_python(str(python), args[1:], ctx)
            return check_command(args, replace(ctx, path=[str(python.parent), *ctx.path], depth=ctx.depth + 1))
    return [(UNKNOWN, f"environment used by uv not found for {project}")]


def _find_command(tokens: List[str], ctx: Context) -> List[Finding]:
    """Check first Python, uv, container, or script command in tokens, skipping commands such as sudo"""
    for i, token in enumerate(tokens):
        name = os.path.basename(token)
        known = _PYTHON.fullmatch(name) or name == 'uv' or name in _CONTAINERS or (name in _SHELLS and i > 0)
        if not known:
            is_command = i == 0 or tokens[i - 1] in ('exec', 'then', 'do', 'else', 'if', '&&', '||')
            program = ctx.which(token) if is_command or '/' in token else None
            known = program is not None and (read_file(program) or b'').startswith(b'#!')
        if known:
            return check_command(tokens[i:], ctx)
    return []


def _check_shell(script: str, ctx: Context) -> List[Finding]:
    """Check commands in shell script"""
    content = read_file(script)
    if content is None:
        return [(UNKNOWN, f"unable to read {script}")]
    return _check_shell_text(content.decode(errors='replace'), script, ctx)


def _check_shell_text(text: str, script: str, ctx: Context) -> List[Finding]:
    """Check shell commands. Doesn't evaluate variables"""
    if _EFILE.search(text):
        return [(USES, f"{script} refers to keyrings.efile")]
    findings : List[Finding] = []
    text = re.sub(r'&&|\|\||;', '\n', text)
    ctx = replace(ctx, depth=ctx.depth + 1)
    for line in text.replace('\\\n', ' ').splitlines():
        try:
            tokens = shlex.split(line, comments=True)
        except ValueError:
            tokens = line.split()
        tokens = [t for t in (token.strip('`;&|(){}') for token in tokens) if t]
        if not tokens:
            continue
        if tokens[0] == 'cd' and len(tokens) > 1 and '$' not in tokens[1]:
            ctx = replace(ctx, workdir=ctx.absolute(tokens[1]))
            tokens = tokens[2:]
        if len(tokens) > 1 and tokens[0] in ('.', 'source') and tokens[1].endswith('/bin/activate'):
            if '$' in tokens[1]:
                findings.append((UNKNOWN, f"{script} activates environment using variable"))
            else:
                ctx = replace(ctx, path=[os.path.dirname(ctx.absolute(tokens[1])), *ctx.path])
            tokens = tokens[2:]
        if _NOT_RUN.intersection(tokens[:2]):
            continue
        if any('$' in token and (_PYTHON.fullmatch(os.path.basename(token)) or token.endswith('.py'))
               for token in tokens):
            findings.append((UNKNOWN, f"{script} runs Python using variable"))
        else:
            findings += _find_command(tokens, ctx)
    return findings


def check_command(argv: List[str], ctx: Context) -> List[Finding]:
    """Check command. Arguments are not included in findings because they could contain secrets"""
    if not argv:
        return []
    if any(_EFILE.search(arg) for arg in argv):
        return [(USES, f"command line of {argv[0]} refers to keyrings.efile")]
    if ctx.depth > _MAX_DEPTH:
        return [(UNKNOWN, f"{argv[0]}: too many levels of scripts")]
    name, args = os.path.basename(argv[0]), list(argv[1:])
    deeper = replace(ctx, depth=ctx.depth + 1)
    if name in _CONTAINERS:
        return [(UNKNOWN, f"{name} runs a container, contents not checked")]
    if name == 'env':
        while args and (args[0].startswith('-') or '=' in args[0]):
            arg = args.pop(0)
            if arg.startswith('-S') and len(arg) > 2:
                args.insert(0, arg[2:])
            elif arg in ('-u', '-C') and args:
                args.pop(0)
        if args and '/' not in args[0] and not _PYTHON.fullmatch(args[0]) and args[0] != 'uv' \
                and ctx.which(args[0]) is None:
            return []  # other interpreter, such as ruby, which is not installed
        return check_command(args, deeper)
    if name in _SHELLS:
        while args and args[0].startswith('-'):
            if re.fullmatch(r'-[A-Za-z]*c', args.pop(0)):
                return _check_shell_text(' '.join(args), f"{name} -c", ctx)
        return _check_shell(ctx.absolute(args[0]), ctx) if args else []
    if name == 'uv':
        return _check_uv(args, ctx)
    program = ctx.which(argv[0])
    if program is None:
        return [(UNKNOWN, f"{argv[0]} not found, or not accessible by root")]
    if _PYTHON.fullmatch(name):
        return _check_python(program, args, ctx)
    content = read_file(program)
    if content is None:
        return [(UNKNOWN, f"unable to read {program}")]
    if not content.startswith(b'#!'):
        return _find_command(args, deeper)  # could be sudo, nice, etc.
    # interpreters such as perl are followed by the script, which must not be checked again
    if program in ctx.seen:
        return []
    ctx.seen.add(program)
    interpreter = content[2:].split(b'\n', 1)[0].decode(errors='replace').split()
    if not interpreter:
        return []
    # scripts installed by pip start with "#!/bin/sh" and "'''exec' python" if path of python is long
    long_python = re.match(rb"#!/bin/sh\n'''exec' \"?([^\"\n]+?)\"? \"\$0\"", content)
    if long_python:
        interpreter = [long_python.group(1).decode(errors='replace')]
    return check_command([*interpreter, program, *args], deeper)


# --- systemd

def _systemctl(*args: str) -> str:
    result = subprocess.run(['systemctl', '--no-pager', *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            stdin=subprocess.DEVNULL, text=True, errors='replace',
                            env={**os.environ, 'LC_ALL': 'C'})
    if result.returncode != 0 and not result.stdout:
        raise RuntimeError(f"systemctl {args[0]} failed: {result.stderr.strip()}")
    return result.stdout


def service_names() -> List[str]:
    """Return names of installed and loaded services"""
    names : Set[str] = set()
    for command in ('list-unit-files', 'list-units'):
        for line in _systemctl(command, '--type=service', '--all', '--plain', '--no-legend').splitlines():
            if line.split():
                names.add(line.split()[0])
    # templates can only be shown with an instance name
    return sorted({n.replace('@.service', '@instance.service') for n in names if n.endswith('.service')})


def parse_show(output: str) -> Iterator[Dict[str, List[str]]]:
    """Parse output of systemctl show, yielding {property: [values]} for each unit"""
    unit : Dict[str, List[str]] = {}
    for line in [*output.splitlines(), '']:
        if not line:
            if unit:
                yield unit
            unit = {}
            continue
        key, separator, value = line.partition('=')
        if separator:
            unit.setdefault(key, []).append(value)


def _home(user: str) -> Optional[str]:
    try:
        return (pwd.getpwuid(int(user)) if user.isdigit() else pwd.getpwnam(user or 'root')).pw_dir
    except (KeyError, OverflowError):
        return None


def check_unit(unit: Dict[str, List[str]]) -> List[Finding]:
    """Return findings for service, most significant first"""

    def value(name: str) -> str:
        return unit.get(name, [''])[0]

    if value('RootDirectory') not in ('', '/') or value('RootImage'):
        return [(UNKNOWN, "has its own root directory, not checked")]
    environment = {}
    try:
        for assignment in shlex.split(value('Environment')):
            name, _, setting = assignment.partition('=')
            environment[name] = setting
    except ValueError:
        pass
    home = _home(value('User'))
    workdir = value('WorkingDirectory').lstrip('!-') or '/'
    if workdir == '~':
        workdir = home or '/'
    ctx = Context(workdir=workdir, home=home)
    if environment.get('PATH'):
        ctx.path = environment['PATH'].split(':')
    ctx.pythonpath = [p for p in environment.get('PYTHONPATH', '').split(':') if p]

    findings : Set[Finding] = set()
    if 'KEYRINGS_EFILE_DIR' in environment or _EFILE.search(environment.get('PYTHON_KEYRING_BACKEND', '')):
        findings.add((USES, "environment configures keyrings.efile"))
    for name in _EXEC_PROPERTIES:
        for command in unit.get(name, []):
            match = re.match(r'\{ path=(.*?) ; argv\[\]=(.*?) ; (?:ignore_errors|flags)=', command)
            if match:
                # quoting of arguments depends on version of systemctl
                try:
                    argv = shlex.split(match.group(2))
                except ValueError:
                    argv = match.group(2).split()
                try:
                    findings.update(check_command([match.group(1), *argv[1:]], ctx))
                except OSError as e:
                    findings.add((UNKNOWN, f"unable to check {match.group(1)}: {e}"))
    return sorted(findings, reverse=True)


def check_services(ef, args: argparse.Namespace) -> int:
    if not is_root():
        return 2
    try:
        names = service_names()
        units = []
        for i in range(0, len(names), 100):
            units += parse_show(_systemctl('show', '--property=' + ','.join(_PROPERTIES), '--', *names[i:i + 100]))
    except (OSError, RuntimeError) as e:
        print(safe_text(str(e)), file=sys.stderr)
        return 2
    counts = dict.fromkeys(LABELS, 0)
    seen = set()
    reports = []
    for unit in units:
        name = unit.get('Id', ['?'])[0]
        if name in seen or unit.get('LoadState') == ['not-found']:
            continue  # aliases are shown with same Id
        seen.add(name)
        findings = check_unit(unit)
        level = findings[0][0] if findings else NO
        counts[level] += 1
        if level != NO or args.all:
            reports.append((-level, name, unit, findings))
    for level, name, unit, findings in sorted(reports, key=lambda r: r[:2]):
        user = unit.get('User', [''])[0] or 'root'
        state = unit.get('ActiveState', ['?'])[0]
        print(f"{LABELS[-level]:<10} {safe_text(name)}  user={safe_text(user)} {safe_text(state)}")
        for _, detail in findings:
            print(f"{'':<10}     {safe_text(detail)}")
    print(f"\nChecked {len(seen)} services: {counts[USES]} use keyrings.efile, "
          f"{counts[INSTALLED]} have it installed but no use was found, {counts[UNKNOWN]} could not be determined")
    return 0
