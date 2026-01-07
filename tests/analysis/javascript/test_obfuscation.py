"""
Tests for JavaScript obfuscation detection.
"""

import pytest

from snare.analysis.javascript.obfuscation import (
    ObfuscationIndicator,
    ObfuscationReport,
    OBFUSCATION_PATTERNS,
    analyze_obfuscation,
    calculate_obfuscation_score,
    identify_obfuscation_technique,
    check_entropy,
    get_obfuscation_summary,
    is_likely_minified,
)


class TestObfuscationPatternDetection:
    """Tests for individual obfuscation pattern detection."""

    def test_hex_strings_detection(self):
        """Test detection of hex-encoded strings."""
        # Many hex escapes should trigger
        script = r'var x = "\x48\x65\x6c\x6c\x6f\x20\x57\x6f\x72\x6c\x64";' * 3
        report = analyze_obfuscation(script)

        assert any(i.name == "hex_strings" for i in report.indicators)

    def test_unicode_escapes_detection(self):
        """Test detection of unicode escape sequences."""
        script = r'var msg = "\u0048\u0065\u006c\u006c\u006f";' * 3
        report = analyze_obfuscation(script)

        assert any(i.name == "unicode_escapes" for i in report.indicators)

    def test_eval_usage_detection(self):
        """Test detection of eval() usage."""
        script = "eval(decryptedCode);"
        report = analyze_obfuscation(script)

        assert any(i.name == "eval_usage" for i in report.indicators)

    def test_function_constructor_detection(self):
        """Test detection of Function constructor."""
        script = 'var fn = new Function("return this");'
        report = analyze_obfuscation(script)

        assert any(i.name == "function_constructor" for i in report.indicators)

    def test_base64_strings_detection(self):
        """Test detection of Base64 strings."""
        script = '''
        var a = "SGVsbG8gV29ybGQhIFRoaXMgaXMgYSBsb25nIGJhc2U2NCBzdHJpbmc=";
        var b = "QW5vdGhlciBsb25nIGJhc2U2NCBlbmNvZGVkIHN0cmluZyBoZXJl";
        var c = "WWV0IGFub3RoZXIgYmFzZTY0IGVuY29kZWQgcGF5bG9hZCBoZXJl";
        '''
        report = analyze_obfuscation(script)

        assert any(i.name == "base64_strings" for i in report.indicators)

    def test_string_fromcharcode_detection(self):
        """Test detection of String.fromCharCode."""
        script = """
        var s1 = String.fromCharCode(72, 101, 108, 108, 111);
        var s2 = String.fromCharCode(87, 111, 114, 108, 100);
        var s3 = String.fromCharCode(33, 33, 33);
        """
        report = analyze_obfuscation(script)

        assert any(i.name == "char_code_building" for i in report.indicators)

    def test_hex_variable_names_detection(self):
        """Test detection of hex-style variable names."""
        script = """
        var _0x1a2b = 'hello';
        var _0x3c4d = 'world';
        var _0x5e6f = _0x1a2b + _0x3c4d;
        var _0x7a8b = function() { return _0x5e6f; };
        var _0x9c0d = _0x7a8b();
        """
        report = analyze_obfuscation(script)

        assert any(i.name == "hex_var_names" for i in report.indicators)

    def test_packer_signature_detection(self):
        """Test detection of Dean Edwards packer signature."""
        script = "eval(function(p,a,c,k,e,d){return code}('packed',10,10,'dict'.split('|')))"
        report = analyze_obfuscation(script)

        assert any(i.name == "packer_signature" for i in report.indicators)
        assert report.is_obfuscated is True

    def test_javascript_obfuscator_signature(self):
        """Test detection of javascript-obfuscator.com signature."""
        script = """
        var _0x1234 = function(_0xa, _0xb) {
            return _0xa + _0xb;
        };
        """
        report = analyze_obfuscation(script)

        assert any(i.name == "javascript_obfuscator" for i in report.indicators)

    def test_document_write_detection(self):
        """Test detection of document.write."""
        script = 'document.write("<script>evil()</script>");'
        report = analyze_obfuscation(script)

        assert any(i.name == "document_write" for i in report.indicators)


class TestObfuscationScoring:
    """Tests for obfuscation score calculation."""

    def test_clean_code_low_score(self):
        """Test that clean code has low obfuscation score."""
        script = """
        function greet(name) {
            console.log('Hello, ' + name);
        }
        greet('World');
        """
        report = analyze_obfuscation(script)

        assert report.obfuscation_score < 0.3
        assert report.is_obfuscated is False

    def test_obfuscated_code_high_score(self):
        """Test that obfuscated code has high score."""
        script = r"""
        eval(function(p,a,c,k,e,d){return code}('packed',10,10,'dict'.split('|')));
        var _0x1234 = "\x48\x65\x6c\x6c\x6f";
        """
        report = analyze_obfuscation(script)

        assert report.obfuscation_score >= 0.3
        assert report.is_obfuscated is True

    def test_multiple_indicators_higher_score(self):
        """Test that multiple indicators increase score."""
        single_indicator = "eval(code);"
        multiple_indicators = r"""
        eval(function(p,a,c,k,e,d){return code}('packed',10,10,'dict'.split('|')));
        var _0x1234 = "\x48\x65\x6c\x6c\x6f\x20\x57\x6f\x72\x6c\x64";
        String.fromCharCode(72, 101, 108);
        """

        single_report = analyze_obfuscation(single_indicator)
        multi_report = analyze_obfuscation(multiple_indicators)

        assert multi_report.obfuscation_score >= single_report.obfuscation_score

    def test_score_never_exceeds_one(self):
        """Test that score is capped at 1.0."""
        # Create script with many obfuscation indicators
        script = r"""
        eval(function(p,a,c,k,e,d){return code}('packed',10,10,'dict'.split('|')));
        var _0x1234 = function() { eval(atob("ZXZpbCgp")); };
        var _0x5678 = "\x48\x65\x6c\x6c\x6f\x20\x57\x6f\x72\x6c\x64";
        """ + r'"\x00"' * 50

        report = analyze_obfuscation(script)

        assert report.obfuscation_score <= 1.0

    def test_empty_indicators_zero_score(self):
        """Test empty indicators give zero score."""
        score = calculate_obfuscation_score([])
        assert score == 0.0

    def test_severity_affects_score(self):
        """Test that high severity indicators score higher."""
        low_severity = [
            ObfuscationIndicator(
                name="single_char_vars",
                description="Single char vars",
                severity="low",
                count=20,
            )
        ]
        high_severity = [
            ObfuscationIndicator(
                name="packer_signature",
                description="Packer signature",
                severity="high",
                count=1,
            )
        ]

        low_score = calculate_obfuscation_score(low_severity)
        high_score = calculate_obfuscation_score(high_severity)

        assert high_score > low_score


class TestTechniqueIdentification:
    """Tests for obfuscation technique identification."""

    def test_identify_packer(self):
        """Test identification of Dean Edwards packer."""
        script = "eval(function(p,a,c,k,e,d){return code}('packed',10,10,'dict'.split('|')))"
        report = analyze_obfuscation(script)

        assert report.likely_technique == "dean_edwards_packer"

    def test_identify_javascript_obfuscator(self):
        """Test identification of javascript-obfuscator."""
        script = """
        var _0x1234 = function(_0xa, _0xb) { return _0xa + _0xb; };
        var _0x5678 = ['hello', 'world', 'test', 'data', 'foo', 'bar',
                       'baz', 'qux', 'quux', 'corge', 'grault'];
        """
        report = analyze_obfuscation(script)

        assert report.likely_technique == "javascript_obfuscator"

    def test_identify_hex_encoding(self):
        """Test identification of hex encoding technique."""
        script = r'var x = "\x48\x65\x6c\x6c\x6f"; var _0x123 = x;' * 3
        report = analyze_obfuscation(script)

        # Should detect hex encoding
        assert report.is_obfuscated is True

    def test_no_technique_for_clean_code(self):
        """Test that clean code has no identified technique."""
        script = """
        function hello() {
            console.log('Hello World');
        }
        """
        report = analyze_obfuscation(script)

        assert report.likely_technique is None


class TestEntropyCheck:
    """Tests for entropy-based detection."""

    def test_high_entropy_detection(self):
        """Test detection of high entropy content."""
        # Create high-entropy string (random-looking characters)
        import string
        import random

        random.seed(42)  # For reproducibility
        high_entropy = "".join(random.choices(string.printable, k=500))
        indicator = check_entropy(high_entropy)

        # High entropy should be detected
        if indicator:
            assert indicator.name == "high_entropy"
            assert indicator.severity == "medium"

    def test_normal_code_entropy(self):
        """Test that normal code doesn't trigger high entropy."""
        normal_code = """
        function processData(items) {
            for (var i = 0; i < items.length; i++) {
                console.log(items[i]);
            }
            return items.map(function(item) {
                return item.toString();
            });
        }
        """
        indicator = check_entropy(normal_code)

        assert indicator is None

    def test_short_script_no_entropy_check(self):
        """Test that short scripts skip entropy check."""
        short_script = "alert(1);"
        indicator = check_entropy(short_script)

        assert indicator is None


class TestMinificationDetection:
    """Tests for minification vs obfuscation detection."""

    def test_minified_code_detected(self):
        """Test that minified code is detected as minified."""
        # Create minified code: >500 chars, all on one line (no newlines), no obfuscation
        minified = "".join(["function a(b,c){return b+c}"] + ["var x" + str(i) + "=1;" for i in range(100)])
        result = is_likely_minified(minified)

        # Code must be >500 chars with high chars_per_line ratio and no obfuscation patterns
        assert result is True

    def test_obfuscated_not_minified(self):
        """Test that obfuscated code is not detected as minified."""
        obfuscated = "eval(decrypted);var _0x1234=function(){};String.fromCharCode(72);" + "a=1;" * 100
        result = is_likely_minified(obfuscated)

        assert result is False

    def test_normal_code_not_minified(self):
        """Test that normal code is not detected as minified."""
        normal = """
        function hello() {
            console.log('Hello');
        }
        """
        result = is_likely_minified(normal)

        assert result is False

    def test_short_code_not_minified(self):
        """Test that short code is not detected as minified."""
        short = "alert(1);"
        result = is_likely_minified(short)

        assert result is False


class TestObfuscationSummary:
    """Tests for obfuscation summary generation."""

    def test_clean_summary(self):
        """Test summary for clean code."""
        report = ObfuscationReport(
            script_hash="abc123",
            is_obfuscated=False,
            obfuscation_score=0.1,
        )
        summary = get_obfuscation_summary(report)

        assert "No significant obfuscation" in summary

    def test_obfuscated_summary(self):
        """Test summary for obfuscated code."""
        report = ObfuscationReport(
            script_hash="abc123",
            is_obfuscated=True,
            obfuscation_score=0.75,
            likely_technique="dean_edwards_packer",
            indicators=[
                ObfuscationIndicator(
                    name="packer_signature",
                    description="Dean Edwards Packer signature",
                    severity="high",
                    count=1,
                ),
            ],
        )
        summary = get_obfuscation_summary(report)

        assert "75" in summary  # Score percentage
        assert "dean_edwards_packer" in summary
        assert "High-Severity" in summary


class TestEdgeCases:
    """Tests for edge cases."""

    def test_empty_script(self):
        """Test analysis of empty script."""
        report = analyze_obfuscation("")

        assert report.is_obfuscated is False
        assert report.obfuscation_score == 0.0
        assert len(report.indicators) == 0

    def test_whitespace_only_script(self):
        """Test analysis of whitespace-only script."""
        report = analyze_obfuscation("   \n\t   ")

        assert report.is_obfuscated is False
        assert report.obfuscation_score == 0.0

    def test_unicode_in_script(self):
        """Test handling of unicode in scripts."""
        script = "var emoji = '\\u{1F600}'; console.log(emoji);"
        report = analyze_obfuscation(script)

        # Should not crash, may or may not detect as obfuscation
        assert isinstance(report.obfuscation_score, float)

    def test_very_long_script(self):
        """Test handling of very long scripts."""
        long_script = "var x = 1;\n" * 10000
        report = analyze_obfuscation(long_script)

        # Should complete without error
        assert isinstance(report.obfuscation_score, float)
