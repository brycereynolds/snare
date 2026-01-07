"""
Deobfuscator - Attempt to deobfuscate JavaScript code.

Uses pattern matching and string manipulation - NEVER executes untrusted code.
"""

import base64
import hashlib
import re
from dataclasses import dataclass

import structlog

logger = structlog.get_logger()


@dataclass
class DeobfuscationResult:
    """Result of deobfuscation attempt."""

    success: bool
    original_hash: str
    deobfuscated: str | None
    technique_used: str | None
    confidence: float  # 0-1, how confident we are in the result
    error: str | None = None


class Deobfuscator:
    """Attempt to deobfuscate JavaScript code."""

    def deobfuscate(self, script: str) -> DeobfuscationResult:
        """
        Try multiple deobfuscation techniques.

        Args:
            script: Obfuscated JavaScript code

        Returns:
            DeobfuscationResult with deobfuscated code if successful
        """
        if not script or not script.strip():
            return DeobfuscationResult(
                success=False,
                original_hash="",
                deobfuscated=None,
                technique_used=None,
                confidence=0.0,
                error="Empty script",
            )

        original_hash = hashlib.sha256(script.encode()).hexdigest()
        result = script

        # Track which techniques were applied
        techniques_applied = []
        total_confidence = 1.0

        # 1. Decode hex strings
        decoded, changed = self.decode_hex_strings(result)
        if changed:
            result = decoded
            techniques_applied.append("hex_decode")

        # 2. Decode unicode escapes
        decoded, changed = self.decode_unicode_escapes(result)
        if changed:
            result = decoded
            techniques_applied.append("unicode_decode")

        # 3. Decode octal escapes
        decoded, changed = self.decode_octal_escapes(result)
        if changed:
            result = decoded
            techniques_applied.append("octal_decode")

        # 4. Decode char codes
        decoded, changed = self.decode_char_codes(result)
        if changed:
            result = decoded
            techniques_applied.append("charcode_decode")

        # 5. Try to unpack eval-based packers
        unpacked = self.unpack_eval(result)
        if unpacked:
            result = unpacked
            techniques_applied.append("eval_unpack")
            total_confidence *= 0.8  # Lower confidence for eval unpacking

        # 6. Decode Base64 strings
        decoded, changed = self.decode_base64_strings(result)
        if changed:
            result = decoded
            techniques_applied.append("base64_decode")

        # 7. Resolve string array references
        resolved, changed = self.decode_string_array(result)
        if changed:
            result = resolved
            techniques_applied.append("string_array_resolve")
            total_confidence *= 0.7  # Lower confidence for string array

        # 8. Beautify the result
        result = self.beautify(result)

        # Check if we made meaningful changes
        if result == script or not techniques_applied:
            return DeobfuscationResult(
                success=False,
                original_hash=original_hash,
                deobfuscated=None,
                technique_used=None,
                confidence=0.0,
                error="No deobfuscation techniques succeeded",
            )

        # Validate result looks like JavaScript
        if not self._looks_like_valid_js(result):
            total_confidence *= 0.5

        technique_str = ", ".join(techniques_applied)

        logger.info(
            "deobfuscation_complete",
            techniques=techniques_applied,
            confidence=total_confidence,
        )

        return DeobfuscationResult(
            success=True,
            original_hash=original_hash,
            deobfuscated=result,
            technique_used=technique_str,
            confidence=round(total_confidence, 2),
        )

    def decode_hex_strings(self, script: str) -> tuple[str, bool]:
        """
        Replace \\xNN sequences with actual characters.

        Args:
            script: JavaScript code

        Returns:
            Tuple of (decoded string, whether changes were made)
        """

        def hex_replacer(match: re.Match) -> str:
            try:
                hex_val = match.group(0)[2:]  # Remove \\x
                return chr(int(hex_val, 16))
            except (ValueError, OverflowError):
                return match.group(0)

        pattern = r"\\x[0-9a-fA-F]{2}"
        result = re.sub(pattern, hex_replacer, script)

        return result, result != script

    def decode_unicode_escapes(self, script: str) -> tuple[str, bool]:
        """
        Replace \\uNNNN sequences with actual characters.

        Args:
            script: JavaScript code

        Returns:
            Tuple of (decoded string, whether changes were made)
        """

        def unicode_replacer(match: re.Match) -> str:
            try:
                hex_val = match.group(0)[2:]  # Remove \\u
                return chr(int(hex_val, 16))
            except (ValueError, OverflowError):
                return match.group(0)

        pattern = r"\\u[0-9a-fA-F]{4}"
        result = re.sub(pattern, unicode_replacer, script)

        return result, result != script

    def decode_octal_escapes(self, script: str) -> tuple[str, bool]:
        """
        Replace octal escape sequences with actual characters.

        Args:
            script: JavaScript code

        Returns:
            Tuple of (decoded string, whether changes were made)
        """

        def octal_replacer(match: re.Match) -> str:
            try:
                octal_val = match.group(0)[1:]  # Remove leading backslash
                return chr(int(octal_val, 8))
            except (ValueError, OverflowError):
                return match.group(0)

        # Match octal escapes but avoid false positives in regex patterns
        pattern = r"\\[0-7]{1,3}"
        result = re.sub(pattern, octal_replacer, script)

        return result, result != script

    def decode_base64_strings(self, script: str) -> tuple[str, bool]:
        """
        Find and decode Base64 strings.

        Args:
            script: JavaScript code

        Returns:
            Tuple of (decoded string, whether changes were made)
        """
        changed = False

        # Pattern for atob() calls
        atob_pattern = r'atob\s*\(\s*["\']([A-Za-z0-9+/=]+)["\']\s*\)'

        def atob_replacer(match: re.Match) -> str:
            nonlocal changed
            try:
                b64_str = match.group(1)
                decoded = base64.b64decode(b64_str).decode("utf-8")
                changed = True
                return f'"{decoded}"'
            except Exception:
                return match.group(0)

        result = re.sub(atob_pattern, atob_replacer, script)

        # Also look for standalone Base64 strings assigned to variables
        # Only decode if they look like valid UTF-8
        standalone_pattern = r'=\s*["\']([A-Za-z0-9+/]{40,}={0,2})["\']'

        def standalone_replacer(match: re.Match) -> str:
            nonlocal changed
            try:
                b64_str = match.group(1)
                decoded = base64.b64decode(b64_str).decode("utf-8")
                # Only replace if decoded looks like text/code
                if all(c.isprintable() or c.isspace() for c in decoded):
                    changed = True
                    return f'= "{decoded}"'
            except Exception:
                pass
            return match.group(0)

        result = re.sub(standalone_pattern, standalone_replacer, result)

        return result, changed

    def unpack_eval(self, script: str) -> str | None:
        """
        Safely unpack eval-based packers.

        Uses regex extraction, NOT actual eval.

        Args:
            script: JavaScript code

        Returns:
            Unpacked code or None if unpacking failed
        """
        # Dean Edwards Packer pattern
        # eval(function(p,a,c,k,e,d){...}('packed code','|split|chars',...))
        packer_pattern = (
            r"eval\(function\(p,a,c,k,e,[dr]\)\{[^}]+\}\("
            r"'([^']+)',"  # Packed code
            r"\d+,"  # a
            r"\d+,"  # c
            r"'([^']+)'\.split\('\|'\)"  # Dictionary
        )

        match = re.search(packer_pattern, script, re.DOTALL)
        if match:
            packed = match.group(1)
            dictionary = match.group(2).split("|")

            try:
                unpacked = self._unpack_dean_edwards(packed, dictionary)
                if unpacked:
                    return unpacked
            except Exception as e:
                logger.debug("dean_edwards_unpack_failed", error=str(e))

        # Simple eval wrapper: eval('...')
        simple_eval_pattern = r"eval\s*\(\s*[\"']([^\"']+)[\"']\s*\)"
        match = re.search(simple_eval_pattern, script)
        if match:
            return match.group(1)

        # eval(decodeURIComponent('...'))
        uri_eval_pattern = r"eval\s*\(\s*decodeURIComponent\s*\(\s*[\"']([^\"']+)[\"']\s*\)\s*\)"
        match = re.search(uri_eval_pattern, script)
        if match:
            try:
                from urllib.parse import unquote

                return unquote(match.group(1))
            except Exception:
                pass

        return None

    def _unpack_dean_edwards(
        self, packed: str, dictionary: list[str]
    ) -> str | None:
        """
        Unpack Dean Edwards packed code.

        Args:
            packed: The packed string
            dictionary: List of replacement words

        Returns:
            Unpacked code or None
        """
        # Replace encoded references with dictionary values
        # Format: \bWORD\b where WORD is base-62 encoded index

        def word_replacer(match: re.Match) -> str:
            word = match.group(0)
            try:
                index = self._decode_base62(word)
                if 0 <= index < len(dictionary) and dictionary[index]:
                    return dictionary[index]
            except Exception:
                pass
            return word

        # Match word boundaries
        result = re.sub(r"\b\w+\b", word_replacer, packed)

        return result if result != packed else None

    def _decode_base62(self, s: str) -> int:
        """Decode a base-62 encoded number."""
        chars = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
        result = 0
        for char in s:
            result = result * 62 + chars.index(char)
        return result

    def decode_char_codes(self, script: str) -> tuple[str, bool]:
        """
        Replace String.fromCharCode sequences with actual strings.

        Args:
            script: JavaScript code

        Returns:
            Tuple of (decoded string, whether changes were made)
        """
        changed = False

        # Pattern: String.fromCharCode(65,66,67) or String.fromCharCode(65, 66, 67)
        pattern = r"String\.fromCharCode\s*\(\s*([0-9,\s]+)\s*\)"

        def charcode_replacer(match: re.Match) -> str:
            nonlocal changed
            try:
                codes_str = match.group(1)
                codes = [int(c.strip()) for c in codes_str.split(",") if c.strip()]
                decoded = "".join(chr(c) for c in codes if 0 <= c <= 0x10FFFF)
                if decoded:
                    changed = True
                    return f'"{decoded}"'
            except (ValueError, OverflowError):
                pass
            return match.group(0)

        result = re.sub(pattern, charcode_replacer, script)

        return result, changed

    def decode_string_array(self, script: str) -> tuple[str, bool]:
        """
        Handle obfuscators that use string arrays.

        Pattern:
        var _0x1234 = ['string1', 'string2', ...];
        ... _0x1234[0] ...

        Replace array references with actual strings.

        Args:
            script: JavaScript code

        Returns:
            Tuple of (decoded string, whether changes were made)
        """
        changed = False

        # Find string array declarations
        array_pattern = r"var\s+(_0x[a-f0-9]+|\w+)\s*=\s*\[([^\]]+)\]"
        match = re.search(array_pattern, script)

        if not match:
            return script, False

        array_name = match.group(0).split("=")[0].strip().replace("var ", "").strip()
        array_content = match.group(2)

        # Parse the array contents
        try:
            # Extract quoted strings
            strings = re.findall(r'["\']([^"\']*)["\']', array_content)
            if not strings or len(strings) < 5:  # Require minimum array size
                return script, False
        except Exception:
            return script, False

        # Replace array index references
        result = script

        # Pattern: arrayName[index] or arrayName['0x' + hex]
        index_pattern = rf"\b{re.escape(array_name)}\s*\[\s*(\d+|0x[a-f0-9]+)\s*\]"

        def index_replacer(match: re.Match) -> str:
            nonlocal changed
            try:
                index_str = match.group(1)
                if index_str.startswith("0x"):
                    index = int(index_str, 16)
                else:
                    index = int(index_str)

                if 0 <= index < len(strings):
                    changed = True
                    return f'"{strings[index]}"'
            except (ValueError, IndexError):
                pass
            return match.group(0)

        result = re.sub(index_pattern, index_replacer, result, flags=re.IGNORECASE)

        return result, changed

    def beautify(self, script: str) -> str:
        """
        Format/beautify JavaScript for readability.

        Args:
            script: JavaScript code

        Returns:
            Beautified code
        """
        # Try to use jsbeautifier if available
        try:
            import jsbeautifier

            opts = jsbeautifier.default_options()
            opts.indent_size = 2
            opts.wrap_line_length = 100
            return jsbeautifier.beautify(script, opts)
        except ImportError:
            pass

        # Fallback: basic formatting
        result = script

        # Add newlines after semicolons (but not in strings)
        # This is a simplified approach
        result = re.sub(r";(?=[^\s])", ";\n", result)

        # Add newlines after opening braces
        result = re.sub(r"\{(?=[^\s])", "{\n", result)

        # Add newlines before closing braces
        result = re.sub(r"(?<=[^\s])\}", "\n}", result)

        return result

    def _looks_like_valid_js(self, script: str) -> bool:
        """
        Basic check if script looks like valid JavaScript.

        Args:
            script: JavaScript code

        Returns:
            True if it looks valid
        """
        # Check for common JavaScript tokens
        js_tokens = [
            r"\bfunction\b",
            r"\bvar\b",
            r"\blet\b",
            r"\bconst\b",
            r"\bif\b",
            r"\bfor\b",
            r"\breturn\b",
            r"=>",
            r"\{\}",
            r"\[\]",
        ]

        matches = sum(1 for token in js_tokens if re.search(token, script))

        # Should have at least a few JS tokens
        return matches >= 2


def safe_eval_extract(script: str) -> str | None:
    """
    Extract packed code from eval() wrappers WITHOUT executing.

    Uses pattern matching to find the string being eval'd.

    NEVER actually execute untrusted JavaScript.

    Args:
        script: JavaScript code with eval wrapper

    Returns:
        Extracted code or None
    """
    deobfuscator = Deobfuscator()
    return deobfuscator.unpack_eval(script)


def attempt_deobfuscation(script: str) -> DeobfuscationResult:
    """
    Convenience function to attempt deobfuscation.

    Args:
        script: JavaScript code

    Returns:
        DeobfuscationResult
    """
    deobfuscator = Deobfuscator()
    return deobfuscator.deobfuscate(script)
