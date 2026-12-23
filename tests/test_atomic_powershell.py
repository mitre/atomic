import importlib
import pkgutil

import pytest

import app.parsers as parsers
from app.parsers.atomic_powershell import Parser
from app.utility.base_parser import PARSER_SIGNALS_FAILURE

# What Windows PowerShell prints for "Get-Item" with a file that does not exist.
POWERSHELL_ERROR = r"""Get-Item : Cannot find path 'C:\no-such-file' because it does not exist.
At line:1 char:1
+ Get-Item C:\no-such-file
+ ~~~~~~~~~~~~~~~~~~~~~~~~
    + CategoryInfo          : ObjectNotFound: (C:\no-such-file:String) [Get-Item], ItemNotFoundException
    + FullyQualifiedErrorId : PathNotFound,Microsoft.PowerShell.Commands.GetItemCommand
"""


class TestCheckedFlags:
    """The flags are whole phrases. A flag of one letter matches nearly every output."""

    def test_the_flag_is_the_whole_phrase(self):
        assert Parser.checked_flags == ['FullyQualifiedErrorId']

    @pytest.mark.parametrize('name', [module.name for module in pkgutil.iter_modules(parsers.__path__)])
    def test_no_parser_of_this_plugin_looks_for_single_letters(self, name):
        parser = importlib.import_module(f'app.parsers.{name}').Parser
        flags = getattr(parser, 'checked_flags', [])
        assert not isinstance(flags, str)
        assert [flag for flag in flags if len(flag) < 2] == []


class TestParse:

    @pytest.mark.parametrize('output', [
        '',
        'Done',
        'hello',
        'Process completed successfully',
        '0 errors found',
        'Error: 0',
        'All good, no issues here.\nAnother clean line.',
        '0123456789 -+*/',
    ])
    def test_output_without_an_error_is_no_failure(self, output):
        assert Parser().parse(output) == []

    @pytest.mark.parametrize('output', [
        POWERSHELL_ERROR,
        POWERSHELL_ERROR.replace('\n', '\r\n'),
        'a first line\n' + POWERSHELL_ERROR + 'a last line',
        'Error: FullyQualifiedErrorId : SomeError',
    ])
    def test_a_powershell_error_is_one_failure(self, output):
        assert Parser().parse(output) == [PARSER_SIGNALS_FAILURE]


class TestParserLineMethod:
    """Test the inherited line() method from BaseParser."""

    def test_line_splits_blob(self):
        parser = Parser()
        lines = list(parser.line('line1\nline2\nline3'))
        assert lines == ['line1', 'line2', 'line3']

    def test_line_strips_outer_whitespace(self):
        parser = Parser()
        lines = list(parser.line('  line1  \n  line2  '))
        # strip() removes leading/trailing whitespace from the whole blob,
        # then splitlines preserves internal whitespace per line
        assert lines == ['line1  ', '  line2']

    def test_line_empty_blob(self):
        parser = Parser()
        lines = list(parser.line(''))
        # ''.strip().splitlines() returns []
        assert lines == []

    def test_line_single_line(self):
        parser = Parser()
        lines = list(parser.line('single'))
        assert lines == ['single']
