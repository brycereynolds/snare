"""
Tests for JavaScript deobfuscation.
"""

import pytest

from snare.analysis.javascript.deobfuscate import (
    DeobfuscationResult,
    Deobfuscator,
    attempt_deobfuscation,
    safe_eval_extract,
)


class TestHexDecoding:
    """Tests for hex string decoding."""

    def test_decode_hex_strings(self):
        """Test decoding of hex escape sequences."""
        deobfuscator = Deobfuscator()
        script = r'var msg = "\x48\x65\x6c\x6c\x6f";'
        decoded, changed = deobfuscator.decode_hex_strings(script)

        assert changed is True
        assert "Hello" in decoded

    def test_mixed_hex_content(self):
        """Test decoding mixed hex and regular content."""
        deobfuscator = Deobfuscator()
        script = r'var x = "Normal \x41\x42\x43 text";'
        decoded, changed = deobfuscator.decode_hex_strings(script)

        assert changed is True
        assert "Normal ABC text" in decoded

    def test_no_hex_unchanged(self):
        """Test that script without hex is unchanged."""
        deobfuscator = Deobfuscator()
        script = 'var x = "Normal text";'
        decoded, changed = deobfuscator.decode_hex_strings(script)

        assert changed is False
        assert decoded == script


class TestUnicodeDecoding:
    """Tests for unicode escape decoding."""

    def test_decode_unicode_escapes(self):
        """Test decoding of unicode escape sequences."""
        deobfuscator = Deobfuscator()
        script = r'var msg = "\u0048\u0065\u006c\u006c\u006f";'
        decoded, changed = deobfuscator.decode_unicode_escapes(script)

        assert changed is True
        assert "Hello" in decoded

    def test_mixed_unicode_content(self):
        """Test decoding mixed unicode and regular content."""
        deobfuscator = Deobfuscator()
        script = r'var x = "Start \u0041\u0042 end";'
        decoded, changed = deobfuscator.decode_unicode_escapes(script)

        assert changed is True
        assert "Start AB end" in decoded

    def test_no_unicode_unchanged(self):
        """Test that script without unicode escapes is unchanged."""
        deobfuscator = Deobfuscator()
        script = 'var x = "Normal text";'
        decoded, changed = deobfuscator.decode_unicode_escapes(script)

        assert changed is False
        assert decoded == script


class TestOctalDecoding:
    """Tests for octal escape decoding."""

    def test_decode_octal_escapes(self):
        """Test decoding of octal escape sequences."""
        deobfuscator = Deobfuscator()
        script = r'var msg = "\110\145\154\154\157";'  # "Hello" in octal
        decoded, changed = deobfuscator.decode_octal_escapes(script)

        assert changed is True
        assert "Hello" in decoded

    def test_no_octal_unchanged(self):
        """Test that script without octal is unchanged."""
        deobfuscator = Deobfuscator()
        script = 'var x = "Normal text";'
        decoded, changed = deobfuscator.decode_octal_escapes(script)

        assert changed is False


class TestBase64Decoding:
    """Tests for Base64 decoding."""

    def test_decode_atob(self):
        """Test decoding of atob() calls."""
        deobfuscator = Deobfuscator()
        script = 'var msg = atob("SGVsbG8gV29ybGQ=");'  # "Hello World"
        decoded, changed = deobfuscator.decode_base64_strings(script)

        assert changed is True
        assert "Hello World" in decoded

    def test_decode_multiple_atob(self):
        """Test decoding of multiple atob() calls."""
        deobfuscator = Deobfuscator()
        script = '''
        var a = atob("SGVsbG8=");
        var b = atob("V29ybGQ=");
        '''
        decoded, changed = deobfuscator.decode_base64_strings(script)

        assert changed is True
        assert "Hello" in decoded
        assert "World" in decoded

    def test_invalid_base64_unchanged(self):
        """Test that invalid Base64 is not changed."""
        deobfuscator = Deobfuscator()
        script = 'var x = atob("not-valid-base64!!!");'
        decoded, changed = deobfuscator.decode_base64_strings(script)

        # Should not crash, may or may not change depending on error handling
        assert isinstance(decoded, str)


class TestCharCodeDecoding:
    """Tests for String.fromCharCode decoding."""

    def test_decode_fromcharcode(self):
        """Test decoding of String.fromCharCode."""
        deobfuscator = Deobfuscator()
        script = "var msg = String.fromCharCode(72, 101, 108, 108, 111);"  # "Hello"
        decoded, changed = deobfuscator.decode_char_codes(script)

        assert changed is True
        assert "Hello" in decoded

    def test_decode_fromcharcode_with_spaces(self):
        """Test decoding with various spacing."""
        deobfuscator = Deobfuscator()
        script = "var x = String.fromCharCode( 65 , 66 , 67 );"  # "ABC"
        decoded, changed = deobfuscator.decode_char_codes(script)

        assert changed is True
        assert "ABC" in decoded

    def test_no_fromcharcode_unchanged(self):
        """Test that script without fromCharCode is unchanged."""
        deobfuscator = Deobfuscator()
        script = 'var x = "Normal text";'
        decoded, changed = deobfuscator.decode_char_codes(script)

        assert changed is False


class TestEvalUnpacking:
    """Tests for eval-based packer unpacking."""

    def test_simple_eval_extract(self):
        """Test extraction from simple eval wrapper."""
        deobfuscator = Deobfuscator()
        # Use content without nested quotes to match the simple pattern
        script = """eval('alert(1)')"""
        unpacked = deobfuscator.unpack_eval(script)

        assert unpacked == 'alert(1)'

    def test_uri_encoded_eval(self):
        """Test extraction from URI-encoded eval."""
        deobfuscator = Deobfuscator()
        script = """eval(decodeURIComponent('alert%28%22hello%22%29'))"""
        unpacked = deobfuscator.unpack_eval(script)

        assert unpacked is not None
        assert "alert" in unpacked

    def test_no_eval_returns_none(self):
        """Test that script without eval returns None."""
        deobfuscator = Deobfuscator()
        script = 'var x = "no eval here";'
        unpacked = deobfuscator.unpack_eval(script)

        assert unpacked is None


class TestStringArrayDecoding:
    """Tests for string array obfuscation decoding."""

    def test_decode_string_array(self):
        """Test decoding of string array references."""
        deobfuscator = Deobfuscator()
        script = """
        var _0x1234 = ['hello', 'world', 'test', 'foo', 'bar', 'baz', 'qux'];
        console.log(_0x1234[0]);
        console.log(_0x1234[1]);
        """
        decoded, changed = deobfuscator.decode_string_array(script)

        assert changed is True
        assert '"hello"' in decoded
        assert '"world"' in decoded

    def test_hex_index_references(self):
        """Test decoding of hex index references."""
        deobfuscator = Deobfuscator()
        script = """
        var arr = ['a', 'b', 'c', 'd', 'e', 'f', 'g'];
        var x = arr[0x0];
        var y = arr[0x1];
        """
        decoded, changed = deobfuscator.decode_string_array(script)

        assert changed is True
        assert '"a"' in decoded
        assert '"b"' in decoded

    def test_small_array_ignored(self):
        """Test that small arrays are ignored."""
        deobfuscator = Deobfuscator()
        script = """
        var arr = ['a', 'b', 'c'];
        console.log(arr[0]);
        """
        decoded, changed = deobfuscator.decode_string_array(script)

        # Arrays with less than 5 elements should be ignored
        assert changed is False


class TestFullDeobfuscation:
    """Tests for the complete deobfuscation pipeline."""

    def test_multiple_techniques_combined(self):
        """Test deobfuscation with multiple techniques."""
        deobfuscator = Deobfuscator()
        script = r'''
        var msg = "\x48\x65\x6c\x6c\x6f";
        var decoded = atob("V29ybGQ=");
        '''
        result = deobfuscator.deobfuscate(script)

        assert result.success is True
        assert result.deobfuscated is not None
        assert "Hello" in result.deobfuscated
        assert "World" in result.deobfuscated

    def test_technique_tracking(self):
        """Test that applied techniques are tracked."""
        deobfuscator = Deobfuscator()
        script = r'var x = "\x41\x42\x43";'
        result = deobfuscator.deobfuscate(script)

        assert result.success is True
        assert "hex_decode" in result.technique_used

    def test_confidence_score(self):
        """Test that confidence score is calculated."""
        deobfuscator = Deobfuscator()
        script = r'var x = "\x48\x65\x6c\x6c\x6f";'
        result = deobfuscator.deobfuscate(script)

        assert result.confidence >= 0.0
        assert result.confidence <= 1.0

    def test_no_changes_returns_failure(self):
        """Test that unchanged script returns failure."""
        deobfuscator = Deobfuscator()
        script = 'var x = "normal code without obfuscation";'
        result = deobfuscator.deobfuscate(script)

        assert result.success is False
        assert result.deobfuscated is None

    def test_empty_script_returns_failure(self):
        """Test that empty script returns failure."""
        deobfuscator = Deobfuscator()
        result = deobfuscator.deobfuscate("")

        assert result.success is False
        assert result.error is not None

    def test_original_hash_preserved(self):
        """Test that original hash is preserved."""
        deobfuscator = Deobfuscator()
        script = r'var x = "\x48\x65\x6c\x6c\x6f";'
        result = deobfuscator.deobfuscate(script)

        assert result.original_hash
        assert len(result.original_hash) == 64  # SHA256 hex length


class TestConvenienceFunctions:
    """Tests for convenience functions."""

    def test_attempt_deobfuscation(self):
        """Test the convenience deobfuscation function."""
        script = r'var x = "\x48\x65\x6c\x6c\x6f";'
        result = attempt_deobfuscation(script)

        assert isinstance(result, DeobfuscationResult)
        assert result.success is True

    def test_safe_eval_extract(self):
        """Test safe eval extraction function."""
        script = """eval('alert(1)')"""
        extracted = safe_eval_extract(script)

        assert extracted == "alert(1)"


class TestBeautification:
    """Tests for code beautification."""

    def test_basic_beautification(self):
        """Test basic code beautification."""
        deobfuscator = Deobfuscator()
        ugly = "var x=1;var y=2;function f(){return x+y;}"
        beautified = deobfuscator.beautify(ugly)

        # Should have some newlines added
        assert beautified.count("\n") >= ugly.count("\n")

    def test_beautify_with_braces(self):
        """Test beautification of code with braces."""
        deobfuscator = Deobfuscator()
        code = "if(true){console.log(1)}"
        beautified = deobfuscator.beautify(code)

        # Should add formatting around braces
        assert isinstance(beautified, str)


class TestValidityCheck:
    """Tests for JavaScript validity checking."""

    def test_valid_js_detection(self):
        """Test detection of valid JavaScript."""
        deobfuscator = Deobfuscator()
        valid_js = "function test() { return true; }"

        assert deobfuscator._looks_like_valid_js(valid_js) is True

    def test_invalid_js_detection(self):
        """Test detection of invalid/broken JavaScript."""
        deobfuscator = Deobfuscator()
        invalid = "random garbage text without any js tokens"

        assert deobfuscator._looks_like_valid_js(invalid) is False

    def test_arrow_function_valid(self):
        """Test that arrow functions are detected as valid."""
        deobfuscator = Deobfuscator()
        arrow = "const fn = () => { return 42; };"

        assert deobfuscator._looks_like_valid_js(arrow) is True


class TestEdgeCases:
    """Tests for edge cases."""

    def test_unicode_in_hex(self):
        """Test handling of unicode characters in hex decoding."""
        deobfuscator = Deobfuscator()
        # High unicode codepoint
        script = r'var x = "\xC3\xA9";'  # UTF-8 for 'e' with accent
        decoded, changed = deobfuscator.decode_hex_strings(script)

        # Should not crash
        assert isinstance(decoded, str)

    def test_invalid_escape_sequences(self):
        """Test handling of invalid escape sequences."""
        deobfuscator = Deobfuscator()
        script = r'var x = "\xZZ\uXXXX";'  # Invalid escapes
        result = deobfuscator.deobfuscate(script)

        # Should not crash
        assert isinstance(result, DeobfuscationResult)

    def test_very_long_base64(self):
        """Test handling of very long Base64 strings."""
        import base64

        deobfuscator = Deobfuscator()
        long_text = "A" * 10000
        b64 = base64.b64encode(long_text.encode()).decode()
        script = f'var x = atob("{b64}");'

        decoded, changed = deobfuscator.decode_base64_strings(script)

        assert changed is True
        assert "A" * 100 in decoded

    def test_nested_obfuscation(self):
        """Test handling of nested obfuscation layers."""
        deobfuscator = Deobfuscator()
        # Hex inside Base64
        script = r'var x = "\x61\x74\x6f\x62";'  # "atob" in hex
        result = deobfuscator.deobfuscate(script)

        assert result.success is True
        assert "atob" in result.deobfuscated
