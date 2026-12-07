#!/usr/bin/env python3
"""
BountyForge v2.0 - JavaScript Deobfuscation Module
Attempts to deobfuscate common obfuscation patterns:
- Hex/Unicode escape decoding
- String array rotation resolution
- eval/Function unpacking
- Base64 decoding
- Packed (p,a,c,k,e,d) unpacking
- JSBeautifier integration
"""

import re
import base64

from .display import log, CY, G, Y, R, BR, DM, RS

# Check for jsbeautifier
try:
    import jsbeautifier
    HAS_BEAUTIFIER = True
except ImportError:
    jsbeautifier = None
    HAS_BEAUTIFIER = False

try:
    from jsbeautifier import unpackers as jsbeautifier_unpackers
    HAS_JSBEAUTIFIER_UNPACKERS = True
except Exception:
    jsbeautifier_unpackers = None
    HAS_JSBEAUTIFIER_UNPACKERS = False


class JSDeobfuscator:
    """
    JavaScript deobfuscation engine.
    Applies multiple deobfuscation techniques in sequence.
    """

    def __init__(self, aggressive=False):
        """
        Args:
            aggressive: If True, apply more aggressive (potentially breaking) techniques
        """
        self.aggressive = aggressive
        self.transforms_applied = []

    def deobfuscate(self, content, url="", quiet=False):
        """
        Apply deobfuscation techniques to JS content.

        Args:
            content: JavaScript source code
            url: Source URL (for logging)

        Returns:
            Tuple of (deobfuscated_content, list_of_transforms_applied)
        """
        self.transforms_applied = []
        original_len = len(content)

        # 1. Decode hex escapes (\x41 → A)
        content = self._decode_hex_escapes(content)

        # 2. Decode unicode escapes (\u0041 → A)
        content = self._decode_unicode_escapes(content)

        # 3. Decode base64 strings
        content = self._decode_base64_strings(content)

        # 4. Run upstream js-beautify safe unpackers when available
        content = self._run_jsbeautifier_unpackers(content)

        # 5. Unpack eval(function(p,a,c,k,e,d)) fallback
        content = self._unpack_packed(content)

        # 6. Resolve String.fromCharCode
        content = self._resolve_fromcharcode(content)

        # 7. Inline simple string concatenation
        if self.aggressive:
            content = self._inline_string_concat(content)

        # 8. Beautify
        content = self._beautify(content)

        if self.transforms_applied and not quiet:
            log("DEOBF", f"Applied {G}{len(self.transforms_applied)}{RS} transforms "
                         f"({original_len} → {len(content)} bytes) "
                         f"{DM}{url.split('/')[-1][:40]}{RS}")

        return content, self.transforms_applied

    def _decode_hex_escapes(self, content):
        """Decode \\x41 → A style hex escapes."""
        hex_pattern = re.compile(r'\\x([0-9a-fA-F]{2})')
        count = len(hex_pattern.findall(content))
        if count > 10:
            def replace_hex(match):
                try:
                    return chr(int(match.group(1), 16))
                except ValueError:
                    return match.group(0)
            content = hex_pattern.sub(replace_hex, content)
            self.transforms_applied.append(f"hex_decode ({count} sequences)")
        return content

    def _decode_unicode_escapes(self, content):
        """Decode \\u0041 → A style unicode escapes."""
        uni_pattern = re.compile(r'\\u([0-9a-fA-F]{4})')
        count = len(uni_pattern.findall(content))
        if count > 10:
            def replace_uni(match):
                try:
                    return chr(int(match.group(1), 16))
                except ValueError:
                    return match.group(0)
            content = uni_pattern.sub(replace_uni, content)
            self.transforms_applied.append(f"unicode_decode ({count} sequences)")
        return content

    def _decode_base64_strings(self, content):
        """Decode atob('...') and explicit base64 strings."""
        atob_pattern = re.compile(r'atob\s*\(\s*["\']([A-Za-z0-9+/=]{16,})["\']\s*\)')
        matches = atob_pattern.findall(content)
        if matches:
            def replace_atob(match):
                try:
                    decoded = base64.b64decode(match.group(1)).decode('utf-8', errors='replace')
                    # Only replace if result looks like readable text
                    if all(c.isprintable() or c in '\n\r\t' for c in decoded):
                        return f'"{decoded}"'
                except Exception:
                    pass
                return match.group(0)
            content = atob_pattern.sub(replace_atob, content)
            self.transforms_applied.append(f"base64_decode ({len(matches)} strings)")
        return content


    def _run_jsbeautifier_unpackers(self, content):
        """Run js-beautify's safe Python unpackers without executing JavaScript."""
        if not HAS_JSBEAUTIFIER_UNPACKERS or not jsbeautifier_unpackers:
            return content
        if len(content) > 5_000_000:
            return content

        applied = []
        try:
            unpacker_modules = getattr(jsbeautifier_unpackers, "UNPACKERS", []) or []
            for unpacker in unpacker_modules:
                try:
                    if not unpacker.detect(content):
                        continue
                    unpacked = unpacker.unpack(content)
                    if unpacked and unpacked != content:
                        content = unpacked
                        applied.append(getattr(unpacker, "__name__", "unpacker").split(".")[-1])
                except Exception:
                    continue
        except Exception:
            return content

        if applied:
            names = ",".join(applied[:5])
            self.transforms_applied.append(f"jsbeautifier_unpackers ({names})")
        return content

    def _unpack_packed(self, content):
        """Unpack eval(function(p,a,c,k,e,d){...}) packed code."""
        packed_pattern = re.compile(
            r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)\s*\{.*?\.split\s*\(\s*'\|'\s*\)\s*\)\s*\)",
            re.DOTALL
        )
        match = packed_pattern.search(content)
        if match:
            try:
                unpacked = self._eval_packed(match.group(0))
                if unpacked and len(unpacked) > 50:
                    content = content[:match.start()] + unpacked + content[match.end():]
                    self.transforms_applied.append("packer_unpack")
            except Exception:
                pass
        return content

    def _eval_packed(self, packed_code):
        """Safely evaluate p,a,c,k,e,d packed code without eval."""
        try:
            # Extract the parameters
            # Pattern: function(p,a,c,k,e,d){...}('payload',base,count,'dict|...')
            param_match = re.search(
                r"\}\s*\(\s*'((?:[^'\\]|\\.)*)'\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*'((?:[^'\\]|\\.)*)'\s*\.split",
                packed_code, re.DOTALL
            )
            if not param_match:
                return None

            payload = param_match.group(1)
            base = int(param_match.group(2))
            count = int(param_match.group(3))
            keywords = param_match.group(4).split('|')

            if count > 10000:
                return None  # Safety limit

            def base_n(num, b):
                """Convert number to base-N string."""
                if num == 0:
                    return '0'
                digits = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                result = ""
                while num > 0:
                    result = digits[num % b] + result
                    num //= b
                return result or '0'

            # Build replacement dict
            while count > 0:
                count -= 1
                key = base_n(count, base)
                if count < len(keywords) and keywords[count]:
                    pass  # keyword exists
                else:
                    if count < len(keywords):
                        keywords[count] = key

            # Replace in payload
            result = payload
            for i in range(len(keywords) - 1, -1, -1):
                key = base_n(i, base)
                if i < len(keywords) and keywords[i]:
                    result = re.sub(r'\b' + re.escape(key) + r'\b', keywords[i], result)

            return result
        except Exception:
            return None

    def _resolve_fromcharcode(self, content):
        """Resolve String.fromCharCode(72,101,108,108,111) → 'Hello'."""
        pattern = re.compile(r'String\.fromCharCode\s*\(([0-9,\s]+)\)')
        matches = pattern.findall(content)
        if matches:
            def replace_charcode(match):
                try:
                    chars = [int(c.strip()) for c in match.group(1).split(',') if c.strip()]
                    result = ''.join(chr(c) for c in chars if 0 <= c <= 0x10FFFF)
                    return f'"{result}"'
                except Exception:
                    return match.group(0)
            content = pattern.sub(replace_charcode, content)
            self.transforms_applied.append(f"fromCharCode ({len(matches)} calls)")
        return content

    def _inline_string_concat(self, content):
        """Inline simple string concatenation: "a" + "b" → "ab"."""
        # Only for adjacent string literals
        pattern = re.compile(r'"([^"\\]*?)"\s*\+\s*"([^"\\]*?)"')
        count = 0
        prev = None
        while prev != content and count < 50:
            prev = content
            content = pattern.sub(r'"\1\2"', content, count=100)
            count += 1
        if count > 1:
            self.transforms_applied.append(f"string_concat_inline ({count} passes)")
        return content

    def _beautify(self, content):
        """Beautify/pretty-print JavaScript using jsbeautifier."""
        if not HAS_BEAUTIFIER:
            return content
        if len(content) > 5_000_000:
            return content  # Skip very large files

        try:
            opts = jsbeautifier.default_options()
            opts.indent_size = 2
            opts.indent_char = ' '
            opts.max_preserve_newlines = 2
            opts.preserve_newlines = True
            opts.jslint_happy = False
            opts.space_after_anon_function = True
            opts.brace_style = 'collapse'
            opts.break_chained_methods = False
            opts.keep_array_indentation = False
            opts.unescape_strings = True

            beautified = jsbeautifier.beautify(content, opts)
            if beautified and len(beautified) > len(content) * 0.5:
                self.transforms_applied.append("jsbeautifier")
                return beautified
        except Exception:
            pass
        return content


def deobfuscate_content(content, url="", aggressive=False, quiet=False):
    """
    Convenience function to deobfuscate JS content.

    Args:
        content: JavaScript source code
        url: Source URL
        aggressive: Apply aggressive transforms
        quiet: Suppress per-file transform logs for bulk runs

    Returns:
        Tuple of (deobfuscated_content, transforms_list)
    """
    deobfuscator = JSDeobfuscator(aggressive=aggressive)
    return deobfuscator.deobfuscate(content, url, quiet=quiet)
