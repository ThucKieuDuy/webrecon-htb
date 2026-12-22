"""Encoded String Detection and Analysis Engine.

Detects, decodes, and analyzes Base64, Base64URL, Hex, and JWT strings in:
- HTML source and attributes
- Inline scripts
- External JavaScript bundles
- JS variables, objects, and configurations

Uses Shannon entropy analysis alongside decodability verification and semantic
payload inspection to classify findings into:
1. Confirmed Secret
2. Potential Secret
3. Encoded Data (e.g. Go gob objects, JSON, serialized states, endpoints)
4. Benign String (e.g. image data URIs, UUIDs, font data)
"""

import base64
import json
import math
import re
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote

from recon.parsers.js_analysis import EncodedFinding


# ==============================================================================
# 1. Shannon Entropy Analysis
# ==============================================================================

def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy (bits per character) of a string."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def mask_string(val: str) -> str:
    """Mask string for safe display in reports and console."""
    s = val.strip()
    if len(s) <= 8:
        return f"{s[:2]}****{s[-2:]}" if len(s) >= 4 else "****"
    return f"{s[:4]}****{s[-4:]}"


# ==============================================================================
# 2. Decoding & Structural Verification
# ==============================================================================

def try_decode_jwt(token: str) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
    """Attempt to decode a 3-part JSON Web Token."""
    parts = token.split(".")
    if len(parts) != 3:
        return None

    # Check that parts look like base64url
    for p in parts[:2]:
        if not re.match(r"^[A-Za-z0-9_\-]+$", p):
            return None

    try:
        def b64url_decode(s: str) -> bytes:
            pad = len(s) % 4
            s_pad = s + ("=" * (4 - pad) if pad else "")
            return base64.urlsafe_b64decode(s_pad)

        header_bytes = b64url_decode(parts[0])
        payload_bytes = b64url_decode(parts[1])

        header = json.loads(header_bytes.decode("utf-8", errors="replace"))
        payload = json.loads(payload_bytes.decode("utf-8", errors="replace"))

        if isinstance(header, dict) and ("alg" in header or "typ" in header):
            return header, payload
    except Exception:
        pass
    return None


def try_decode_hex(s: str) -> Optional[bytes]:
    """Attempt to decode a hex string."""
    if len(s) < 16 or len(s) % 2 != 0:
        return None
    if not re.match(r"^[0-9a-fA-F]+$", s):
        return None
    try:
        return bytes.fromhex(s)
    except Exception:
        return None


def _printable_ascii_ratio(raw_bytes: bytes) -> float:
    """Return fraction of bytes that are printable ASCII or standard whitespace."""
    if not raw_bytes:
        return 0.0
    printable_count = sum(1 for b in raw_bytes if 32 <= b <= 126 or b in (9, 10, 13))
    return printable_count / len(raw_bytes)


def _is_meaningful_utf8_text(text: str) -> bool:
    """Verify decoded UTF-8 string has >=90% printable chars and isn't symbol gibberish."""
    if not text:
        return False
    printable = sum(1 for ch in text if (ch.isprintable() and ord(ch) != 127) or ch in "\t\n\r")
    if (printable / len(text)) < 0.90:
        return False
    meaningful = sum(
        1 for ch in text
        if ch.isalnum() or ch.isspace() or ch in "{}[]():,.\"'=/?&-_;@+*%$#!~"
    )
    return (meaningful / len(text)) >= 0.85


def _passes_unpadded_base64_quality(s_unquoted: str, decoded: bytes) -> bool:
    """Reject JS identifiers and kebab-case CSS strings that decode into binary noise."""
    if (
        b"gob." in decoded
        or b"*gob." in decoded
        or decoded.startswith(b"\xac\xed\x00\x05")
        or re.match(rb"^[aObis]:[0-9]+:", decoded)
    ):
        return True

    has_padding = "=" in s_unquoted
    is_pure_alpha = bool(re.fullmatch(r"[A-Za-z]+", s_unquoted))
    is_kebab_css = bool(re.fullmatch(r"[a-z]+(?:-[a-z0-9]+)+", s_unquoted))

    utf8_text: Optional[str] = None
    try:
        utf8_text = decoded.decode("utf-8")
    except UnicodeDecodeError:
        utf8_text = None

    if not has_padding:
        if is_pure_alpha or is_kebab_css:
            return utf8_text is not None and _is_meaningful_utf8_text(utf8_text)

        if utf8_text is not None:
            return _is_meaningful_utf8_text(utf8_text)

        # Non-UTF8 unpadded bytes: allow only if predominantly printable structured data
        # or long high-entropy cryptographic token (excluding plain words)
        if _printable_ascii_ratio(decoded) >= 0.85:
            return True
        if len(s_unquoted) >= 32 and shannon_entropy(s_unquoted) >= 4.5:
            return True
        return False

    # Padded Base64: still reject low-printable binary garbage unless long high-entropy token
    if utf8_text is not None:
        return _is_meaningful_utf8_text(utf8_text)
    if _printable_ascii_ratio(decoded) >= 0.75:
        return True
    if len(s_unquoted) >= 32 and shannon_entropy(s_unquoted) >= 4.5:
        return True
    return False


def try_decode_base64(s: str) -> Optional[bytes]:
    """Attempt to decode Base64, Base64URL, or URL-encoded Base64 string strictly."""
    raw = (s or "").strip()
    if len(raw) < 16:
        return None

    # Preprocess URL-encoded sequences (%3D, %2B, %2F, etc.)
    if "%" in raw:
        if not re.fullmatch(r"(?:[A-Za-z0-9+/_\-=]|%[0-9A-Fa-f]{2})+", raw):
            return None
        s_unquoted = unquote(raw)
    else:
        s_unquoted = raw

    if len(s_unquoted) < 12:
        return None

    # Filter out strings with invalid characters after URL-decoding
    if not re.match(r"^[A-Za-z0-9+/_\-=]+$", s_unquoted):
        return None

    # Handle URL-safe base64 characters
    s_norm = s_unquoted.replace("-", "+").replace("_", "/")
    pad = len(s_norm) % 4
    if pad:
        s_norm += "=" * (4 - pad)

    try:
        decoded = base64.b64decode(s_norm, validate=True)
        # Avoid false positives: single-byte or tiny decodes
        if len(decoded) < 8:
            return None
        if not _passes_unpadded_base64_quality(s_unquoted, decoded):
            return None
        return decoded
    except Exception:
        return None


# ==============================================================================
# 3. Payload Semantic Inspection (Gob, JSON, Endpoints, Secrets)
# ==============================================================================

def inspect_decoded_payload(raw_bytes: bytes) -> Dict[str, Any]:
    """Inspect decoded byte content for Go gob, JSON, endpoints, and credentials."""
    info: Dict[str, Any] = {
        "is_json": False,
        "is_go_gob": False,
        "is_java_serialized": False,
        "is_php_serialized": False,
        "has_sensitive_keywords": False,
        "endpoints": [],
        "printable_strings": [],
        "preview": "",
    }

    # Extract printable ASCII sequences (length >= 4)
    printable = [p.decode("latin1") for p in re.findall(rb"[ -~]{4,}", raw_bytes)]
    info["printable_strings"] = printable

    # 1. Check for Go gob serialization (e.g. gob.VerifyTicketAuthenticity)
    if b"gob." in raw_bytes or b"*gob." in raw_bytes:
        info["is_go_gob"] = True
        # Find exact gob type or struct name
        gob_match = re.search(r"\*?gob\.[a-zA-Z0-9_\.]+", " ".join(printable))
        gob_target = gob_match.group(0) if gob_match else "Go gob serialized object"
        info["preview"] = f"[Go gob object] {gob_target}"

    # 2. Check for Java serialization
    elif raw_bytes.startswith(b"\xac\xed\x00\x05"):
        info["is_java_serialized"] = True
        info["preview"] = "[Java Serialized Object]"

    # 3. Check for PHP serialization
    elif re.match(rb'^[aObis]:[0-9]+:', raw_bytes):
        info["is_php_serialized"] = True
        info["preview"] = "[PHP Serialized Object]"

    # 4. Check for JSON format
    else:
        try:
            text = raw_bytes.decode("utf-8").strip()
            if (text.startswith("{") and text.endswith("}")) or (text.startswith("[") and text.endswith("]")):
                parsed_json = json.loads(text)
                info["is_json"] = True
                # Compact JSON preview
                info["preview"] = f"[JSON] {json.dumps(parsed_json, ensure_ascii=False)[:80]}"
        except Exception:
            pass

    # 5. Extract endpoints / paths
    joined_text = " ".join(printable)
    found_urls = re.findall(r"(?:https?://[^\s\"']+|/(?:api|v[0-9]|tickets|admin|auth|download)[a-zA-Z0-9_\-\./]*)", joined_text)
    if found_urls:
        info["endpoints"] = list(set(found_urls))
        if not info["preview"]:
            info["preview"] = f"[Endpoints: {', '.join(info['endpoints'][:2])}]"

    # 6. Sensitive keywords inspection
    if re.search(r"(?i)\b(?:password|passwd|secret|secret[_-]?key|api[_-]?key|client[_-]?secret|private[_-]?key|access[_-]?token|bearer)\b", joined_text):
        info["has_sensitive_keywords"] = True

    # Fallback preview if not set yet
    if not info["preview"] and printable:
        info["preview"] = " | ".join(printable[:3])[:80]

    return info


# Benign HTML attributes that routinely carry non-secret high-entropy hashes/paths
BENIGN_HTML_ATTRS = {"integrity", "nonce", "srcset", "d", "viewbox", "clip-path"}

# Subresource Integrity (SRI) hash format: sha256-..., sha384-..., sha512-...
SRI_HASH_REGEX = re.compile(r"^sha(?:256|384|512)-[A-Za-z0-9+/=]{20,}$", re.IGNORECASE)

# Sensitive naming hints for distinguishing real hex/base64 secrets from build/chunk hashes
SENSITIVE_HINTS = (
    "token", "auth", "secret", "password", "passwd", "key",
    "ticket", "credential", "cred", "session", "sig", "hmac", "api", "bearer",
)


def is_benign_media_bytes(raw_bytes: bytes) -> bool:
    """Return True if decoded bytes match common image, font, SVG, or PDF file headers."""
    if not raw_bytes or len(raw_bytes) < 4:
        return False
    if raw_bytes.startswith((
        b"\x89PNG\r\n\x1a\n",
        b"\xff\xd8\xff",
        b"GIF87a",
        b"GIF89a",
        b"wOFF",
        b"wOF2",
        b"OTTO",
        b"%PDF-",
    )):
        return True
    if len(raw_bytes) >= 12 and raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == b"WEBP":
        return True
    head = raw_bytes[:200].lstrip().lower()
    if head.startswith((b"<svg", b"<?xml")) and b"<svg" in head:
        return True
    return False


# ==============================================================================
# 4. Encoded String Detector
# ==============================================================================

class EncodedStringDetector:
    """Analyzes text (HTML or JS) to extract and classify encoded and high-entropy strings."""

    # Candidate regex pattern for tokens (quoted strings, attribute values, or variable assignments)
    CANDIDATE_REGEX = re.compile(
        r"""(?<![a-zA-Z0-9_\-\./])(["'`])((?:[a-zA-Z0-9_\+\/=-]|%[0-9A-Fa-f]{2}){16,})\1"""
    )

    # HTML attributes pattern (value="...", data-*="...", etc.)
    ATTR_REGEX = re.compile(
        r"""(?i)\b([a-zA-Z0-9_\-]+)\s*=\s*(["'])((?:[a-zA-Z0-9_\+\/=-]|%[0-9A-Fa-f]{2}){16,})\2"""
    )

    # Unquoted HTML attributes (e.g. <input type=hidden value=eyJ...>)
    UNQUOTED_ATTR_REGEX = re.compile(
        r"""(?i)\b([a-zA-Z0-9_\-]+)\s*=\s*((?:[a-zA-Z0-9_\+\/=-]|%[0-9A-Fa-f]{2}){16,})(?=[\s>])"""
    )

    # URL query parameters (e.g. ?token=abc%2Bdef%3D)
    QUERY_PARAM_REGEX = re.compile(
        r"""(?i)[?&]([a-zA-Z0-9_\-]+)=((?:[a-zA-Z0-9_\+\/=-]|%[0-9A-Fa-f]{2}){16,})(?=[&#"'\s<>]|$)"""
    )

    # HTML comments & inner text tokens
    HTML_COMMENT_REGEX = re.compile(r"<!--(.*?)-->", re.DOTALL)
    HTML_TEXT_REGEX = re.compile(r">([^<]{16,})<")
    TOKEN_SCAN_REGEX = re.compile(
        r"""(?<![a-zA-Z0-9_\+\/=%\.-])((?:[a-zA-Z0-9_\+\/=-]|%[0-9A-Fa-f]{2}){16,})(?![a-zA-Z0-9_\+\/=%-])"""
    )

    # JS variable/key assignment (token = "...", auth: "...")
    JS_VAR_REGEX = re.compile(
        r"""(?i)\b([a-zA-Z0-9_$]+)\s*[:=]\s*(["'])((?:[a-zA-Z0-9_\+\/=-]|%[0-9A-Fa-f]{2}){16,})\2"""
    )

    # JWT pattern
    JWT_REGEX = re.compile(
        r"""\b(eyJ[a-zA-Z0-9_\-]{8,}\.eyJ[a-zA-Z0-9_\-]{8,}\.[a-zA-Z0-9_\-]+)\b"""
    )

    @classmethod
    def analyze_text(
        cls,
        content: str,
        source_file: str,
        is_html: bool = False,
    ) -> List[EncodedFinding]:
        """Extract and classify all encoded/high-entropy strings from HTML or JS code."""
        findings: List[EncodedFinding] = []
        seen_raws = set()

        if not content:
            return findings

        # Precompute line offsets for accurate line and column tracking
        line_offsets = []
        offset = 0
        for line in content.splitlines(keepends=True):
            line_offsets.append(offset)
            offset += len(line)

        def get_line_col(pos: int) -> Tuple[int, int]:
            # Binary search or scan
            line_num = 1
            for idx, l_off in enumerate(line_offsets):
                if pos >= l_off:
                    line_num = idx + 1
                else:
                    break
            col_num = pos - line_offsets[line_num - 1] + 1
            return line_num, col_num

        def get_context(pos: int, length: int) -> str:
            start = max(0, pos - 40)
            end = min(len(content), pos + length + 40)
            ctx = content[start:end].replace("\r", " ").replace("\n", " ").strip()
            return f"...{ctx}..."

        # ----------------------------------------------------------------------
        # A. Priority 1: JWT Tokens
        # ----------------------------------------------------------------------
        for match in cls.JWT_REGEX.finditer(content):
            token = match.group(1).strip()
            if token in seen_raws:
                continue

            jwt_data = try_decode_jwt(token)
            if jwt_data:
                seen_raws.add(token)
                header, payload = jwt_data
                pos = match.start(1)
                l_num, c_num = get_line_col(pos)
                ent = shannon_entropy(token)

                alg = header.get("alg", "JWT")
                payload_str = json.dumps(payload, ensure_ascii=False)[:80]

                findings.append(
                    EncodedFinding(
                        source_file=source_file,
                        line_number=l_num,
                        column_number=c_num,
                        encoding_type="jwt",
                        detection_method="jwt_parser",
                        confidence=95,
                        classification="Confirmed Secret",
                        entropy=round(ent, 3),
                        raw_value=token,
                        masked_value=mask_string(token),
                        context=get_context(pos, len(token)),
                        decoded_preview=f"[{alg}] {payload_str}",
                        details={"header": header, "payload": payload},
                    )
                )

        # ----------------------------------------------------------------------
        # B. Priority 2: Candidates in JS variables and HTML attributes
        # ----------------------------------------------------------------------
        candidates: List[Tuple[str, str, int, str]] = []  # (var_name/attr, raw_val, pos, method)

        if is_html:
            for m in cls.ATTR_REGEX.finditer(content):
                attr_name = m.group(1).lower()
                val = m.group(3).strip()
                candidates.append((f"attr:{attr_name}", val, m.start(3), "attribute_scan"))

            for m in cls.UNQUOTED_ATTR_REGEX.finditer(content):
                attr_name = m.group(1).lower()
                val = m.group(2).strip()
                candidates.append((f"attr:{attr_name}", val, m.start(2), "attribute_scan"))

            for m in cls.QUERY_PARAM_REGEX.finditer(content):
                param_name = m.group(1).lower()
                val = m.group(2).strip()
                candidates.append((f"param:{param_name}", val, m.start(2), "query_param_scan"))

            for cm in cls.HTML_COMMENT_REGEX.finditer(content):
                comment_body = cm.group(1)
                base_pos = cm.start(1)
                for tm in cls.TOKEN_SCAN_REGEX.finditer(comment_body):
                    val = tm.group(1).strip()
                    candidates.append(("html_comment", val, base_pos + tm.start(1), "html_comment_scan"))

            for txm in cls.HTML_TEXT_REGEX.finditer(content):
                text_body = txm.group(1)
                base_pos = txm.start(1)
                for tm in cls.TOKEN_SCAN_REGEX.finditer(text_body):
                    val = tm.group(1).strip()
                    candidates.append(("html_text", val, base_pos + tm.start(1), "html_text_scan"))

        for m in cls.JS_VAR_REGEX.finditer(content):
            var_name = m.group(1).lower()
            val = m.group(3).strip()
            candidates.append((f"var:{var_name}", val, m.start(3), "variable_scan"))

        for m in cls.CANDIDATE_REGEX.finditer(content):
            val = m.group(2).strip()
            candidates.append(("quoted_string", val, m.start(2), "regex_pattern"))

        # ----------------------------------------------------------------------
        # C. Process and Classify Candidates
        # ----------------------------------------------------------------------
        for tag, raw_val, pos, method in candidates:
            if raw_val in seen_raws:
                continue

            # Skip benign data URIs, SRI hashes, asset filenames, and benign HTML attributes
            if raw_val.startswith(("data:image", "data:font", "data:application")):
                continue
            prefix_ctx = content[max(0, pos - 40):pos].lower()
            if ";base64," in prefix_ctx and re.search(r"data:(?:image|font|application)/", prefix_ctx):
                continue
            if SRI_HASH_REGEX.match(raw_val):
                continue
            if tag.startswith("attr:") and tag.split(":", 1)[1] in BENIGN_HTML_ATTRS:
                continue
            if re.search(r"\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|html?|php|json|map)$", raw_val, re.I):
                continue

            # Skip common CSS / UUIDs / Pure numbers / Repeated characters
            if len(set(raw_val)) <= 3:
                continue
            if re.match(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", raw_val, re.I):
                # UUID is benign
                continue

            ent = shannon_entropy(raw_val)
            has_hint = any(h in tag.lower() for h in SENSITIVE_HINTS)

            # 1. Try Hex Decode
            hex_bytes = try_decode_hex(raw_val)
            if hex_bytes:
                seen_raws.add(raw_val)
                l_num, c_num = get_line_col(pos)
                hex_info = inspect_decoded_payload(hex_bytes)

                # Classify Hex
                if hex_info["has_sensitive_keywords"]:
                    cls_label = "Confirmed Secret"
                    conf = 90
                elif ent >= 3.8 and len(raw_val) in (32, 40, 64, 128) and has_hint:
                    # High-entropy hash/token in a sensitive variable/attribute context
                    cls_label = "Potential Secret"
                    conf = 80
                    if not hex_info["preview"]:
                        hex_info["preview"] = f"[Hex Hash/Token len={len(raw_val)}]"
                elif hex_info["is_json"] or hex_info["endpoints"] or hex_info["is_go_gob"]:
                    cls_label = "Encoded Data"
                    conf = 85
                elif ent >= 3.8 and len(raw_val) in (32, 40, 64, 128):
                    # Likely Webpack/Vite chunk hash or asset digest without sensitive context
                    cls_label = "Benign String"
                    conf = 45
                    if not hex_info["preview"]:
                        hex_info["preview"] = f"[Asset/Chunk Hex Digest len={len(raw_val)}]"
                elif ent < 3.0:
                    cls_label = "Benign String"
                    conf = 50
                else:
                    cls_label = "Encoded Data"
                    conf = 75

                findings.append(
                    EncodedFinding(
                        source_file=source_file,
                        line_number=l_num,
                        column_number=c_num,
                        encoding_type="hex",
                        detection_method=method,
                        confidence=conf,
                        classification=cls_label,
                        entropy=round(ent, 3),
                        raw_value=raw_val,
                        masked_value=mask_string(raw_val),
                        context=get_context(pos, len(raw_val)),
                        decoded_preview=hex_info["preview"] or "[Hex decoded binary]",
                        details=hex_info,
                    )
                )
                continue

            # 2. Try Base64 / Base64URL Decode
            b64_bytes = try_decode_base64(raw_val)
            if b64_bytes:
                seen_raws.add(raw_val)
                # Filter out raw embedded images, fonts, SVGs, and PDFs (even without data: prefix)
                if is_benign_media_bytes(b64_bytes):
                    continue

                l_num, c_num = get_line_col(pos)
                b64_info = inspect_decoded_payload(b64_bytes)

                # Detection method: tag if found via attribute or variable
                det_method = method
                if "attr:" in tag:
                    det_method = "attribute_scan"
                elif "var:" in tag:
                    det_method = "variable_scan"
                elif ent >= 4.2:
                    det_method = "entropy_analysis"

                # Classify Base64
                if b64_info["has_sensitive_keywords"]:
                    cls_label = "Confirmed Secret"
                    conf = 95
                elif b64_info["is_go_gob"]:
                    # Serialized Go gob object (e.g. VerifyTicketAuthenticity)
                    cls_label = "Encoded Data"
                    conf = 90
                elif b64_info["is_json"] or b64_info["is_java_serialized"] or b64_info["is_php_serialized"]:
                    cls_label = "Encoded Data"
                    conf = 85
                elif b64_info["endpoints"]:
                    cls_label = "Encoded Data"
                    conf = 85
                elif has_hint and ent >= 4.0:
                    cls_label = "Potential Secret"
                    conf = 85
                    if not b64_info["preview"]:
                        b64_info["preview"] = "[High-Entropy Encoded Token]"
                elif ent >= 4.5 and len(raw_val) >= 32 and not b64_info["printable_strings"]:
                    # Very high entropy raw cryptographic token/ciphertext
                    cls_label = "Potential Secret"
                    conf = 80
                    b64_info["preview"] = "[High-Entropy Random/Encrypted Token]"
                elif b64_info["printable_strings"] and _printable_ascii_ratio(b64_bytes) >= 0.85:
                    # Contains readable strings with high printable ratio
                    cls_label = "Encoded Data"
                    conf = 75
                else:
                    cls_label = "Benign String"
                    conf = 40

                if method in ("html_text_scan", "html_comment_scan") and cls_label == "Benign String":
                    continue

                unquoted_val = unquote(raw_val) if "%" in raw_val else raw_val
                enc_type = "base64url" if ("-" in unquoted_val or "_" in unquoted_val) else "base64"
                if "%" in raw_val:
                    b64_info["url_encoded"] = True
                    b64_info["unquoted_value"] = unquoted_val

                findings.append(
                    EncodedFinding(
                        source_file=source_file,
                        line_number=l_num,
                        column_number=c_num,
                        encoding_type=enc_type,
                        detection_method=det_method,
                        confidence=conf,
                        classification=cls_label,
                        entropy=round(ent, 3),
                        raw_value=raw_val,
                        masked_value=mask_string(raw_val),
                        context=get_context(pos, len(raw_val)),
                        decoded_preview=b64_info["preview"] or "[Base64 decoded bytes]",
                        details=b64_info,
                    )
                )

        # Sort findings: Confirmed Secret first, then Potential Secret, then Encoded Data
        class_order = {
            "Confirmed Secret": 0,
            "Potential Secret": 1,
            "Encoded Data": 2,
            "Benign String": 3,
        }
        return sorted(findings, key=lambda f: (class_order.get(f.classification, 99), -f.confidence))
