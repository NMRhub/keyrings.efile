"""Tests of keyrings.efile.cli package"""
import contextlib
import io
import os
import sys
import tempfile
from pathlib import Path
from unittest import TestCase, mock

from keyrings.efile import legacy
from keyrings_efile_cli import check_services as cs
from keyrings_efile_cli import convert_all
from keyrings_efile_cli.cli import main
from keyrings_efile_cli.cli_util import safe_text
from . import test_EncryptedFile


class TestMain(TestCase):

    def test_help(self):
        out = io.StringIO()
        with self.assertRaises(SystemExit) as raised, contextlib.redirect_stdout(out):
            main(['-h'])
        self.assertEqual(raised.exception.code, 0)
        for command in ('list', 'show', 'delete', 'convert-all', 'check-services'):
            self.assertIn(command, out.getvalue())


class TestConvertAll(TestCase):
    """convert_user as current user; switching users requires root"""

    def setUp(self) -> None:
        # reuse creation of old format files
        self.fixture = test_EncryptedFile.TestLegacy()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def test_convert_user(self):
        convert_all._preload()
        result = convert_all.convert_user(os.getuid())
        self.assertIn(['svc', 'bob', 'converted'], result['entries'])
        self.assertEqual(result['messages'], [])
        self.assertTrue((self.fixture.dir / 'data.json').exists())

    def test_problem_reported(self):
        self.fixture.old_data.chmod(0o666)
        result = convert_all.convert_user(os.getuid())
        self.assertEqual(result['entries'], [])
        self.assertEqual(len(result['messages']), 1)

    def test_find_users(self):
        for name in ('data', 'data01', 'datax', f'data{os.getuid()}.lock', f'data{os.getuid() + 1}'):
            (self.fixture.old / name).touch()
        users = convert_all.find_users()
        self.assertEqual(set(users), {os.getuid(), os.getuid() + 1})
        self.assertIn('owned by', users[os.getuid() + 1])

    def test_no_files(self):
        with mock.patch.object(legacy, 'LEGACY_DIR', '/nonexistent/dir'):
            self.assertEqual(convert_all.find_users(), {})


class TestCheckServices(TestCase):

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(os.path.realpath(tmp.name))
        cs.read_file.cache_clear()
        cs._imports.cache_clear()

    def write(self, name: str, text: str = '') -> str:
        path = self.tmp / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return str(path)

    def venv(self, name: str, efile: bool) -> str:
        """create minimal files of a virtual environment, returning its python"""
        self.write(f'{name}/pyvenv.cfg', 'include-system-site-packages = false\n')
        self.write(f'{name}/lib/python3.12/site-packages/README')
        if efile:
            self.write(f'{name}/lib/python3.12/site-packages/keyrings_efile-4.2.dist-info/METADATA')
        python = self.tmp / name / 'bin/python'
        python.parent.mkdir()
        python.symlink_to(sys.executable)
        return str(python)

    def level(self, *argv: str, **context) -> int:
        findings = cs.check_command(list(argv), cs.Context(**context))
        return max((level for level, _ in findings), default=cs.NO)

    def test_python_script(self):
        with_efile, without = self.venv('a', True), self.venv('b', False)
        script = self.write('app/main.py', 'import helper\n')
        self.write('app/helper.py', 'def f():\n    import keyring\n')
        plain = self.write('app/plain.py', 'import os\n')
        self.assertEqual(self.level(with_efile, '-u', script), cs.USES)
        self.assertEqual(self.level(without, script), cs.NO)
        self.assertEqual(self.level(with_efile, plain), cs.INSTALLED)
        self.assertEqual(self.level(with_efile, str(self.tmp / 'missing.py')), cs.UNKNOWN)
        self.assertEqual(self.level(with_efile, '-c', 'pass'), cs.UNKNOWN)

    def test_module(self):
        python = self.venv('a', True)
        self.write('a/lib/python3.12/site-packages/pkg/__init__.py')
        self.write('a/lib/python3.12/site-packages/pkg/__main__.py', 'from . import db\n')
        self.write('a/lib/python3.12/site-packages/pkg/db.py', 'from keyring import get_password\n')
        self.assertEqual(self.level(python, '-m', 'pkg'), cs.USES)

    def test_entry_point_with_module_argument(self):
        python = self.venv('a', True)
        server = self.write('a/bin/gunicorn', f'#!{python}\nimport sys\n')
        self.write('app/wsgi.py', 'import keyring\n')
        self.assertEqual(self.level(server, 'wsgi:app', workdir=str(self.tmp / 'app')), cs.USES)
        self.assertEqual(self.level(server), cs.INSTALLED)

    def test_shell(self):
        python = self.venv('a', True)
        self.write('app/main.py', 'import keyring\n')
        app = self.tmp / 'app'
        activate = python.replace('/python', '/activate')
        for text in (f'cd {app}\nexec {python} main.py "$@"\n',
                     f'cd {app} && nohup {python} main.py &\n',
                     f'. {activate}\ncd {app}\npython main.py\n'):
            self.write('run.sh', '#!/bin/bash\n' + text)
            cs.read_file.cache_clear()
            self.assertEqual(self.level(str(self.tmp / 'run.sh')), cs.USES, text)
            self.assertEqual(self.level('/bin/sh', '-c', text), cs.USES, text)
        self.assertEqual(self.level('/bin/sh', '-c', '$VENV/bin/python main.py'), cs.UNKNOWN)

    def test_other_interpreters(self):
        # /bin/cat represents perl, etc.
        self.assertEqual(self.level(self.write('a.pl', '#!/bin/cat\n')), cs.NO)
        self.assertEqual(self.level(self.write('b.pl', '#!/usr/bin/env cat\n')), cs.NO)
        self.assertEqual(self.level(self.write('c.rb', '#!/usr/bin/env no-such-ruby\n')), cs.NO)

    def test_shell_calls_itself(self):
        script = self.tmp / 'self.sh'
        self.write('self.sh', f'#!/bin/sh\nif [ -x /bin/sh ]; then\n  {script} again\nfi\necho /usr/bin/python x\n')
        self.assertEqual(self.level(str(script)), cs.NO)

    def test_uv(self):
        text = '#!/usr/bin/env -S uv run --script\n# /// script\n# dependencies = ["{}"]\n# ///\n'
        uses = self.write('uses.py', text.format('keyrings.efile'))
        other = self.write('other.py', text.format('requests'))
        self.assertEqual(self.level(uses), cs.USES)
        self.assertEqual(self.level(other), cs.NO)
        self.assertEqual(self.level('uv', 'run', uses), cs.USES)

    def test_unit(self):
        python = self.venv('a', True)
        script = self.write('main.py', 'import keyring\n')
        output = (f"Id=a.service\nUser=\nEnvironment=\nExecStart={{ path={python} ; argv[]={python} {script} --pw=x ; "
                  f"ignore_errors=no ; start_time=[n/a] }}\n\nId=b.service\n")
        first, second = cs.parse_show(output)
        findings = cs.check_unit(first)
        self.assertEqual(findings[0][0], cs.USES)
        self.assertNotIn('--pw', findings[0][1])
        self.assertEqual(cs.check_unit(second), [])

    def test_fifo(self):
        os.mkfifo(self.tmp / 'fifo')
        self.assertIsNone(cs.read_file(str(self.tmp / 'fifo')))

    def test_safe_text(self):
        self.assertEqual(safe_text('a\x1b[2Jb\n'), 'a\\x1b[2Jb\\n')
