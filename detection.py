import asyncio
import base64
import html
import os
import math
import re
import socket
import time
from contextlib import closing
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Dict, List, Optional, Type
from urllib.parse import unquote, unquote_plus, urljoin, urlparse

import requests

# ---------------------------------------------------------------------------
# Optional BiLSTM model imports — detection still works without them.
# ---------------------------------------------------------------------------
try:
    import numpy as np
    import torch
    from transformers import AutoTokenizer
    _BILSTM_IMPORTS_OK = True
except ImportError:
    _BILSTM_IMPORTS_OK = False


@dataclass(frozen=True)
class ParsedAccessLog:
    raw_line: str
    remote_host: str
    timestamp: Optional[str]
    method: str
    request_target: str
    protocol: str
    status_code: int
    bytes_sent: Optional[int]
    referer: Optional[str] = None
    user_agent: Optional[str] = None
    # POST/PUT/PATCH body captured from extended log format.
    # Apache can be configured to append body data using mod_security or a
    # custom LogFormat directive that appends  |BODY:<base64-or-raw-body>
    # at the end of the access log line.
    request_body: Optional[str] = None
    # Additional HTTP headers captured via |HDR_Name:value extensions.
    # e.g. |HDR_Cookie:session=abc123 |HDR_X-Forwarded-For:10.0.0.1
    additional_headers: Dict[str, str] = field(default_factory=dict)
    log_format: str = "apache"


# ==============================================================================
# Log Format Parsers (Adapter Pattern)
# ==============================================================================

class LogParser(ABC):
    """Base class for all log format parsers."""

    _header_pattern = re.compile(r'\|HDR_([A-Za-z0-9_-]+):(\S+)')

    @abstractmethod
    def parse(self, line: str) -> Optional[ParsedAccessLog]:
        ...

    @staticmethod
    def decode_body(raw: str) -> str:
        if not raw or raw in {"-", ""}:
            return ""
        url_decoded = unquote(raw.replace("+", " "))
        if url_decoded and all(0x08 <= ord(c) <= 0x7E or c in "\r\n\t" for c in url_decoded[:200]):
            return url_decoded
        import base64
        try:
            decoded = base64.b64decode(raw + "==").decode("utf-8", errors="replace")
            if decoded and all(0x08 <= ord(c) <= 0x7E or c in "\r\n\t" for c in decoded[:200]):
                return decoded
        except Exception:
            pass
        return url_decoded

    @staticmethod
    def extract_headers(raw_line: str) -> Dict[str, str]:
        headers: Dict[str, str] = {}
        for m in LogParser._header_pattern.finditer(raw_line):
            name = m.group(1)
            raw_val = m.group(2)
            val = LogParser.decode_body(raw_val)
            headers[name] = val
        return headers

    @staticmethod
    def normalize_request_target(request_target: str) -> str:
        rt = (request_target or "").strip()
        if rt.startswith(("http://", "https://")):
            parsed_target = urlparse(rt)
            rt = parsed_target.path or "/"
            if parsed_target.query:
                rt = f"{rt}?{parsed_target.query}"
        return rt or "/"


class ApacheParser(LogParser):
    _pattern = re.compile(
        r'(?P<remote_host>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+'
        r'"(?P<method>[A-Z]+)\s+(?P<request_target>[^"]*?)\s+(?P<protocol>[^"]+)"\s+'
        r'(?P<status>\d{3})\s+(?P<size>\S+)'
        r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
        r'(?:\s+\|BODY:(?P<request_body>\S+))?'
    )

    def parse(self, line: str) -> Optional[ParsedAccessLog]:
        text = (line or "").strip()
        if not text:
            return None
        match = self._pattern.match(text)
        if not match:
            return None
        return self._build(match, text, is_nginx=False)

    @staticmethod
    def _build(match, text: str, is_nginx: bool) -> ParsedAccessLog:
        size_value = match.group("size")
        bytes_sent = None if size_value in {None, "-", ""} else int(size_value)
        raw_body = match.group("request_body") if match.lastgroup and "request_body" in match.groupdict() else None
        request_body = LogParser.decode_body(raw_body) if raw_body else None
        return ParsedAccessLog(
            raw_line=text,
            remote_host=match.group("remote_host"),
            timestamp=match.group("timestamp"),
            method=match.group("method"),
            request_target=LogParser.normalize_request_target(match.group("request_target")),
            protocol=match.group("protocol"),
            status_code=int(match.group("status")),
            bytes_sent=bytes_sent,
            referer=match.group("referer"),
            user_agent=match.group("user_agent"),
            request_body=request_body,
            additional_headers=LogParser.extract_headers(text),
            log_format="nginx" if is_nginx else "apache",
        )


class NginxParser(LogParser):
    _pattern = re.compile(
        r'(?P<remote_host>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+'
        r'"(?P<method>[A-Z]+)\s+(?P<request_target>[^"]*?)'
        r'(?:\s+(?P<protocol>[A-Z]+/\d+\.\d+))?"\s+'
        r'(?P<status>\d{3})\s+(?P<size>\S+)'
        r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
        r'(?:\s+\|BODY:(?P<request_body>\S+))?'
    )

    def parse(self, line: str) -> Optional[ParsedAccessLog]:
        text = (line or "").strip()
        if not text:
            return None
        match = self._pattern.match(text)
        if not match:
            return None
        return ApacheParser._build(match, text, is_nginx=True)


class CustomParser(LogParser):
    def __init__(self, format_pattern: str):
        self._pattern = re.compile(format_pattern)

    def parse(self, line: str) -> Optional[ParsedAccessLog]:
        text = (line or "").strip()
        if not text:
            return None
        match = self._pattern.match(text)
        if not match:
            return None
        return self._build(match, text)

    def _build(self, match, text: str) -> ParsedAccessLog:
        def g(name: str, default=""):
            return match.group(name) if match.lastgroup and name in match.groupdict() else default
        size_value = g("size")
        bytes_sent = None if size_value in {None, "-", ""} else int(size_value) if size_value else None
        return ParsedAccessLog(
            raw_line=text,
            remote_host=g("remote_host"),
            timestamp=g("timestamp"),
            method=g("method"),
            request_target=LogParser.normalize_request_target(g("request_target")),
            protocol=g("protocol"),
            status_code=int(g("status", "0")) if g("status") else 0,
            bytes_sent=bytes_sent,
            referer=g("referer") or None,
            user_agent=g("user_agent") or None,
            request_body=LogParser.decode_body(g("request_body")),
            additional_headers=LogParser.extract_headers(text),
            log_format="custom",
        )


class FormatDetector:
    """Auto-detects log format by trying known parsers in order."""

    def __init__(self):
        self._parsers: List[LogParser] = [ApacheParser(), NginxParser()]
        self._cached_parser: Optional[LogParser] = None
        self._cached_key: Optional[str] = None

    def register(self, parser: LogParser) -> None:
        self._parsers.append(parser)

    def detect(self, line: str) -> Optional[LogParser]:
        text = (line or "").strip()
        if not text:
            return None
        for parser in self._parsers:
            if parser.parse(line):
                return parser
        return None

    def detect_and_cache(self, line: str) -> Optional[LogParser]:
        if self._cached_parser and self._cached_key and line.startswith(self._cached_key):
            return self._cached_parser
        parser = self.detect(line)
        if parser:
            self._cached_parser = parser
            self._cached_key = line[:40]
        return parser


class TimestampNormalizer:
    @staticmethod
    def to_iso(value: Optional[str]) -> Optional[str]:
        if not value:
            return None
        for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S"):
            try:
                return datetime.strptime(value, fmt).isoformat()
            except ValueError:
                continue
        return value


class DetectionEngine:
    # OWASP Top 10 2025 aligned — maps all A01–A10 categories with
    # hybrid rule + ML detection for each risk class.
    _shared_system = None          # holds {"model": ..., "tokenizer": ..., "config": ...}
    _model_ready: Optional[bool] = None
    _model_error: Optional[str] = None
    _model_source = "owasp-2025-hybrid"

    # Fallback if model.py is missing BILSTM_CLASS_LABELS (must match model.Config.num_labels).
    _FALLBACK_CLASS_LABELS = (
        "Normal", "Injection", "XSS", "PathTraversal",
        "AuthFailure", "SSRF", "CommandInjection", "Scanner",
    )
    _FALLBACK_CLASS_TO_OWASP = {
        "Normal": "Benign",
        "Injection": "A03-Injection",
        "XSS": "A03-Injection",
        "PathTraversal": "A01-BrokenAccessControl",
        "AuthFailure": "A07-IdentificationAuthFailures",
        "SSRF": "A10-ServerSideRequestForgery",
        "CommandInjection": "A03-Injection",
        "Scanner": "A05-SecurityMisconfiguration",
    }
    _context_multipliers = {
        "/admin": 3.0,
        "/administrator": 3.0,
        "/login": 2.0,
        "/signin": 2.0,
        "/upload": 4.0,
        "/api/upload": 4.0,
        "/debug": 4.0,
        "/.env": 5.0,
        "/.git": 5.0,
        "/server-status": 4.0,
        "/config": 4.0,
        "/phpinfo": 4.0,
        "/proxy": 4.0,
        "/fetch": 4.0,
    }
    def __init__(self):
        self._format_detector = FormatDetector()
        self.scanner = WebsiteScanner()
        self.ip_request_times: Dict[str, List[float]] = {}
        self.ip_failed_login_times: Dict[str, List[float]] = {}
        self.ip_admin_login_attempts: Dict[str, List[tuple]] = {}
        self.ip_state: Dict[str, str] = {}
        self.ip_signal_counts: Dict[str, Dict[str, int]] = {}
        self.ip_session_profiles: Dict[str, Dict[str, object]] = {}
        self.ip_admin_path_access: Dict[str, List[tuple]] = {}

    @staticmethod
    def safe_target_name(target_url: str) -> str:
        normalized = target_url if target_url.startswith(("http://", "https://")) else f"http://{target_url}"
        parsed = urlparse(normalized)
        raw_target = parsed.netloc or target_url or "target"
        return re.sub(r"[^a-zA-Z0-9._-]+", "_", raw_target).strip("_") or "target"

    @classmethod
    def default_live_log_path(cls, target_url: str) -> str:
        default_log_dir = os.path.join(os.path.dirname(__file__), "detection", "live_logs")
        os.makedirs(default_log_dir, exist_ok=True)
        return os.path.join(default_log_dir, f"{cls.safe_target_name(target_url)}.access.log")

    def _ensure_model_loaded(self) -> None:
        """Load the BiLSTM checkpoint once; fall back gracefully to rule-only mode."""
        if DetectionEngine._model_ready is not None:
            return

        if not _BILSTM_IMPORTS_OK:
            DetectionEngine._model_ready = False
            DetectionEngine._model_error = "torch/transformers not installed – rule-based mode"
            return

        # Checkpoint: env override, else project root next to this file.
        checkpoint_path = os.environ.get("CYBERGUARD_LOG_CLASSIFIER_PATH", "").strip()
        if not checkpoint_path:
            checkpoint_path = os.path.join(os.path.dirname(__file__), "log_classifier_checkpoint.pth")
        if not os.path.exists(checkpoint_path):
            DetectionEngine._model_ready = False
            DetectionEngine._model_error = (
                f"log_classifier_checkpoint.pth not found at {checkpoint_path} – rule-based mode"
            )
            return

        try:
            # Import the architecture from model.py (same directory).
            import importlib.util

            model_py = os.path.join(os.path.dirname(__file__), "model.py")
            spec = importlib.util.spec_from_file_location("_detection_model_module", model_py)
            mod = importlib.util.module_from_spec(spec)
            assert spec.loader is not None
            spec.loader.exec_module(mod)

            config = mod.Config()
            if getattr(mod, "assert_label_contract", None):
                mod.assert_label_contract(config)

            class_labels = tuple(
                getattr(mod, "BILSTM_CLASS_LABELS", DetectionEngine._FALLBACK_CLASS_LABELS)
            )
            class_to_owasp = dict(
                getattr(mod, "BILSTM_CLASS_TO_OWASP", DetectionEngine._FALLBACK_CLASS_TO_OWASP)
            )
            if len(class_labels) != getattr(config, "num_labels", len(class_labels)):
                raise ValueError(
                    f"model.Config.num_labels ({config.num_labels}) != len(BILSTM_CLASS_LABELS) ({len(class_labels)})"
                )

            bilstm = mod.BiLSTMClassifier(config)

            checkpoint = torch.load(checkpoint_path, map_location="cpu")
            state_dict = checkpoint.get("model_state_dict") if isinstance(checkpoint, dict) else checkpoint
            if not isinstance(state_dict, dict):
                raise ValueError("checkpoint does not contain a PyTorch state_dict")
            if state_dict and all(str(key).startswith("module.") for key in state_dict):
                state_dict = {str(key).removeprefix("module."): value for key, value in state_dict.items()}
            bilstm.load_state_dict(state_dict)
            bilstm.eval()

            tokenizer = AutoTokenizer.from_pretrained(
                "distilbert-base-uncased",
                local_files_only=True,
            )

            DetectionEngine._shared_system = {
                "model": bilstm,
                "tokenizer": tokenizer,
                "config": config,
                "extract_features": mod.extract_log_features,
                "class_labels": class_labels,
                "class_to_owasp": class_to_owasp,
                "checkpoint_path": checkpoint_path,
            }
            DetectionEngine._model_ready = True
            DetectionEngine._model_source = "owasp-bilstm-hybrid"
            DetectionEngine._model_error = None
        except Exception as exc:
            DetectionEngine._model_ready = False
            DetectionEngine._model_error = f"Model load failed ({exc}) – rule-based mode"

    async def scan_target(self, target_url: str, progress_callback=None) -> Dict:
        return await asyncio.to_thread(self._scan_target_sync, target_url, progress_callback)

    def _scan_target_sync(self, target_url: str, progress_callback=None) -> Dict:
        started = time.time()
        normalized_target = self._normalize_target(target_url)
        log_file_path = self.default_live_log_path(normalized_target)
        self._progress(progress_callback, "initializing", "Loading saved receiver traffic")
        self._ensure_model_loaded()
        metrics = {
            "duration_seconds": 0.0,
            "mode": "saved_live_log_analysis",
            "saved_log_path": log_file_path,
            "log_lines_received": 0,
            "requests_parsed": 0,
            "ignored_internal_test_requests": 0,
            "suspicious_events": 0,
            "model_enabled": bool(DetectionEngine._model_ready),
            "model_source": DetectionEngine._model_source,
            "model_error": DetectionEngine._model_error,
            "model_checkpoint": (
                (DetectionEngine._shared_system or {}).get("checkpoint_path")
                if DetectionEngine._model_ready
                else None
            ),
            "target": normalized_target,
            "ml_predictions": [],
            "normalized_logs": [],
            "normalized_logs_count": 0,
        }

        if not os.path.exists(log_file_path):
            self._progress(progress_callback, "missing_log", f"No receiver log found for {normalized_target}: {log_file_path}")
            metrics["duration_seconds"] = round(time.time() - started, 2)
            metrics["findings_by_severity"] = self._findings_by_severity([])
            return {
                "status": "completed",
                "risk_score": 0,
                "metrics": metrics,
                "findings": [],
            }

        self._progress(progress_callback, "analyzing_log", f"Analyzing receiver log file {log_file_path}")
        findings: List[Dict] = []
        seen_findings = set()
        with open(log_file_path, "r", encoding="utf-8", errors="ignore") as handle:
            for raw_line in handle:
                if not raw_line.strip():
                    continue
                metrics["log_lines_received"] += 1
                analyzed = self.analyze_log_line(normalized_target, raw_line.rstrip("\n"))
                if not analyzed or not analyzed.get("parsed"):
                    continue

                metrics["requests_parsed"] += 1
                parsed = analyzed["parsed"]
                normalized_log = analyzed.get("normalized")
                self._append_normalized_metric(metrics, normalized_log)
                metrics["last_request_target"] = parsed.request_target
                metrics["last_status_code"] = parsed.status_code
                metrics["last_source_ip"] = parsed.remote_host
                if normalized_log:
                    metrics["last_normalized_pattern"] = normalized_log.get("normalized_pattern")

                if analyzed.get("ignored"):
                    metrics["ignored_internal_test_requests"] += 1
                    continue

                finding = analyzed.get("finding")
                if not finding:
                    continue

                prediction = analyzed.get("prediction") or {}
                if prediction:
                    metrics["ml_predictions"].append({
                        "label_id": prediction.get("label_id"),
                        "label": finding["owasp"],
                        "owasp_category": finding.get("owasp_category"),
                        "attack_type": finding.get("attack_type"),
                        "model_label": prediction.get("label"),
                        "confidence": prediction.get("confidence", finding["confidence"]),
                        "model_confidence": prediction.get("confidence", finding["confidence"]),
                        "confidence_type": prediction.get("confidence_type", "rule_confidence"),
                        "request_text": parsed.request_target,
                        "is_malicious": bool(prediction.get("is_malicious", True)),
                        "source_ip": parsed.remote_host,
                        "status_code": parsed.status_code,
                        "normalized_pattern": (normalized_log or {}).get("normalized_pattern"),
                        "endpoint": (normalized_log or {}).get("endpoint"),
                        "classifier": finding.get("classifier", "rule"),
                        "needs_analyst_review": bool(prediction.get("needs_analyst_review", False)),
                        "session_context": prediction.get("session_context"),
                        "pattern_validation": prediction.get("pattern_validation"),
                        # BiLSTM-specific fields (present only when model is loaded)
                        "bilstm_label": prediction.get("bilstm_label"),
                        "bilstm_confidence": prediction.get("bilstm_confidence"),
                    })
                    metrics["ml_predictions"] = metrics["ml_predictions"][-100:]

                metrics["suspicious_events"] += 1
                metrics["last_detected_label"] = prediction.get("label", finding["owasp"])
                dedupe_key = (finding["owasp"], finding["location"], finding["evidence"])
                if dedupe_key not in seen_findings:
                    seen_findings.add(dedupe_key)
                    findings.append(finding)

        self._progress(progress_callback, "finalizing", f"Classified {metrics['requests_parsed']} requests from saved traffic")
        metrics["duration_seconds"] = round(time.time() - started, 2)
        metrics["findings_by_severity"] = self._findings_by_severity(findings)
        metrics["correlated_sessions"] = self._summarize_correlated_sessions()
        risk_score = self._calculate_risk_score(findings)

        return {
            "status": "completed",
            "risk_score": risk_score,
            "metrics": metrics,
            "findings": findings,
        }

    def _progress(self, callback, step: str, message: str) -> None:
        if callback:
            callback(step, message)

    @staticmethod
    def normalize_raw_log_line(line: str) -> str:
        text = (line or "").strip()
        if not text:
            return ""
        text = re.sub(r"\s+", " ", text)
        text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text)
        return text

    @staticmethod
    def build_normalized_lines(raw_lines: list) -> list:
        result = []
        buf = ""
        for raw_line in raw_lines:
            text = DetectionEngine.normalize_raw_log_line(raw_line)
            if not text:
                continue
            is_start = bool(
                re.match(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|[a-fA-F0-9:]+|[a-zA-Z][\w.-]+\.[a-zA-Z]{2,})", text)
            )
            if is_start:
                if buf:
                    result.append(buf)
                buf = text
            else:
                buf = f"{buf} {text}" if buf else text
        if buf:
            result.append(buf)
        return result

    @staticmethod
    def normalize_log_format(line: str) -> str:
        text = DetectionEngine.normalize_raw_log_line(line)
        if not text:
            return ""

        if text.startswith("-") or text.startswith("#"):
            return ""

        hash_pos = text.find(" #")
        if hash_pos >= 3:
            before = text[:hash_pos].strip()
            if (
                before
                and re.match(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', before.split()[0])
            ):
                text = before

        text = re.sub(r"\s+", " ", text)
        return text

    def _scan_headers(self, target_url: str) -> List[Dict]:
        findings = []
        for item in self.scanner.scan(target_url):
            owasp = "A05-SecurityMisconfiguration"
            severity = "warning"
            if item["cat"] == "A02":
                owasp = "A02-CryptographicFailures"
                severity = "high"
            elif item["cat"] == "A06":
                owasp = "A06-VulnerableOutdatedComponents"
                severity = "warning"
            elif item["cat"] == "A09":
                owasp = "A09-SecurityLoggingMonitoringFailures"
                severity = "warning"

            findings.append(
                {
                    "owasp": owasp,
                    "severity": severity,
                    "title": item["msg"],
                    "description": f"Passive security check flagged: {item['msg']}.",
                    "evidence": item["msg"],
                    "location": target_url,
                    "remediation": self._remediation_for_owasp(owasp),
                    "confidence": 65,
                }
            )
        return findings

    def _predict_request(
        self,
        base_url: str,
        method: str,
        request_target: str,
        request_body: Optional[str] = None,
        source_ip: Optional[str] = None,
        status_code: int = 0,
        referer: Optional[str] = None,
        user_agent: Optional[str] = None,
        additional_headers: Optional[Dict[str, str]] = None,
    ) -> Optional[Dict]:
        # Always run the rule engine first — it is the authority for risk scoring,
        # rate signals, and IP state tracking.
        rule_result = self._evaluate_rule_prediction(
            base_url=base_url,
            method=method,
            request_target=request_target,
            request_body=request_body,
            source_ip=source_ip or "unknown",
            status_code=status_code,
            referer=referer,
            user_agent=user_agent,
            additional_headers=additional_headers,
        )

        # If the BiLSTM model is loaded, run it in parallel and fuse results.
        if DetectionEngine._model_ready and DetectionEngine._shared_system:
            ml_result = self._run_bilstm(method, request_target, request_body, status_code)
            if ml_result:
                return self._fuse_rule_and_ml(rule_result, ml_result)

        return rule_result

    # ------------------------------------------------------------------
    # BiLSTM inference
    # ------------------------------------------------------------------

    def _run_bilstm(
        self,
        method: str,
        request_target: str,
        request_body: Optional[str],
        status_code: int,
    ) -> Optional[Dict]:
        """Run the trained BiLSTM classifier on a single request and return a
        standardised prediction dict, or None on any error."""
        try:
            sys_obj = DetectionEngine._shared_system
            model = sys_obj["model"]
            tokenizer = sys_obj["tokenizer"]
            config = sys_obj["config"]
            extract_features = sys_obj["extract_features"]
            class_labels: tuple = sys_obj.get("class_labels", DetectionEngine._FALLBACK_CLASS_LABELS)
            class_to_owasp: Dict[str, str] = sys_obj.get(
                "class_to_owasp", DetectionEngine._FALLBACK_CLASS_TO_OWASP
            )

            # Build the same log-string format the model was trained on.
            body_snippet = f" BODY:{request_body[:120]}" if request_body else ""
            log_str = f'{method} {request_target} HTTP/1.1" {status_code}{body_snippet}'

            # Tokenise
            encoding = tokenizer(
                log_str,
                truncation=True,
                padding="max_length",
                max_length=config.max_length,
                return_tensors="pt",
            )
            input_ids = encoding["input_ids"]

            # Hand-crafted features
            feats = extract_features(log_str)
            feats_tensor = torch.tensor(feats).unsqueeze(0)

            with torch.no_grad():
                logits = model(input_ids, feats_tensor)
                probs = torch.softmax(logits, dim=1)[0]
                pred_idx = int(torch.argmax(probs).item())
                confidence = float(probs[pred_idx].item()) * 100.0

            if pred_idx < 0 or pred_idx >= len(class_labels):
                return None
            label_name = class_labels[pred_idx]
            owasp_label = class_to_owasp.get(label_name, "A09-SecurityLoggingMonitoringFailures")
            is_malicious = label_name != "Normal"

            return {
                "label_id": pred_idx,
                "label": owasp_label,
                "bilstm_label": label_name,
                "confidence": round(confidence, 1),
                "is_malicious": is_malicious,
                "confidence_type": "bilstm_softmax",
                "needs_analyst_review": confidence < 60.0 and is_malicious,
            }
        except Exception:
            return None

    # ------------------------------------------------------------------
    # Fusion: combine rule result with BiLSTM result
    # ------------------------------------------------------------------

    def _fuse_rule_and_ml(self, rule: Dict, ml: Dict) -> Dict:
        """Merge the deterministic rule result with the BiLSTM prediction.

        Strategy:
        - Rule engine owns: risk_score, events, ip_state, rate signals.
        - BiLSTM can *upgrade* is_malicious and *refine* the OWASP label when
          the rule engine returned Benign but the model is confident.
        - Final confidence is a weighted blend (rules 60 %, BiLSTM 40 %) unless
          both agree, in which case confidence is boosted.
        """
        fused = dict(rule)

        ml_label = ml.get("label", "Benign")
        ml_conf = ml.get("confidence", 0.0)
        ml_malicious = ml.get("is_malicious", False)
        bilstm_label = ml.get("bilstm_label", "Normal")

        rule_malicious = rule.get("is_malicious", False)
        rule_conf = rule.get("confidence", 45.0)
        rule_label = rule.get("label", "Benign")

        # ── Agreement: both say malicious ────────────────────────────────
        if rule_malicious and ml_malicious:
            blended = round(rule_conf * 0.55 + ml_conf * 0.45)
            # Rule label is more fine-grained (e.g. SQLI vs generic Injection),
            # so keep it unless the rule only produced a weak fallback label.
            chosen_label = rule_label if rule_label != "A09-SecurityLoggingMonitoringFailures" else ml_label
            fused.update({
                "label": chosen_label,
                "confidence": min(blended + 8, 97),   # agreement bonus
                "is_malicious": True,
                "classifier": "hybrid",
                "confidence_type": "hybrid_agreement",
                "bilstm_label": bilstm_label,
                "bilstm_confidence": ml_conf,
                "needs_analyst_review": False,
            })

        # ── ML finds threat that rules missed ────────────────────────────
        elif not rule_malicious and ml_malicious and ml_conf >= 65.0:
            session_context = rule.get("session_context") or {}
            pattern_validation = rule.get("pattern_validation") or {}
            context_score = int(session_context.get("score", 0) or 0)
            pattern_score = int(pattern_validation.get("score", 0) or 0)
            weakly_supported = context_score < 4 and pattern_score < 3
            adjusted_confidence = round(ml_conf * (0.45 if weakly_supported else 0.75))
            fused.update({
                "label": ml_label,
                "confidence": adjusted_confidence,
                "is_malicious": not weakly_supported or ml_conf >= 92.0,
                "classifier": "bilstm",
                "confidence_type": "bilstm_context_discount" if weakly_supported else "bilstm_only",
                "bilstm_label": bilstm_label,
                "bilstm_confidence": ml_conf,
                "needs_analyst_review": weakly_supported or ml_conf < 80.0,
            })

        # ── Rules find threat, ML says clean (rule wins, flag for review) ─
        elif rule_malicious and not ml_malicious:
            fused.update({
                "classifier": "rule_override",
                "confidence_type": "rule_override",
                "bilstm_label": bilstm_label,
                "bilstm_confidence": ml_conf,
                "needs_analyst_review": rule.get("risk_score", 0) < 12,
            })

        # ── Both say benign ───────────────────────────────────────────────
        else:
            fused.update({
                "classifier": "hybrid_clean",
                "bilstm_label": bilstm_label,
                "bilstm_confidence": ml_conf,
            })

        return fused

    def parse_access_log_line(self, log_line: str) -> Optional[ParsedAccessLog]:
        text = (log_line or "").strip()
        if not text:
            return None
        parser = self._format_detector.detect_and_cache(text)
        if not parser:
            return None
        return parser.parse(text)

    @staticmethod
    def _decode_body_field(raw: str) -> str:
        return LogParser.decode_body(raw)

    def normalize_parsed_log(self, parsed: ParsedAccessLog) -> Dict[str, object]:
        parsed_target = urlparse(parsed.request_target or "/")
        endpoint = parsed_target.path or "/"
        query = parsed_target.query or ""
        normalized_query = self._normalize_log_value(query)
        pattern_validation = self._payload_pattern_validation(parsed.request_target, parsed.request_body or "")
        body = parsed.request_body
        body_snippet = body[:300] if body else None
        ref = parsed.referer or ""
        ua = parsed.user_agent or ""
        ref_validation = self._payload_pattern_validation(ref, "") if ref and ref != "-" else {"hits": []}
        ua_validation = self._payload_pattern_validation(ua, "") if ua and ua != "-" else {"hits": []}
        ref_sig = self._collect_signature_hits(ref, "") if ref and ref != "-" else []
        ua_sig = self._collect_signature_hits(ua, "") if ua and ua != "-" else []

        extra_headers: Dict[str, object] = {}
        for hdr_name, hdr_val in parsed.additional_headers.items():
            hdr_pv = self._payload_pattern_validation(hdr_val, "")
            hdr_sig = self._collect_signature_hits(hdr_val, "")
            extra_headers[hdr_name] = {
                "value": hdr_val[:200],
                "has_attack": len(hdr_pv.get("hits", [])) > 0 or len(hdr_sig) > 0,
            }

        return {
            "timestamp": self._parse_apache_timestamp(parsed.timestamp),
            "source_ip": parsed.remote_host,
            "method": parsed.method,
            "endpoint": endpoint,
            "query_params": query,
            "normalized_pattern": normalized_query,
            "status_code": int(parsed.status_code),
            "response_size": parsed.bytes_sent,
            "request_body": body_snippet,
            "has_body": body is not None,
            "referer": ref if ref and ref != "-" else None,
            "user_agent": ua if ua and ua != "-" else None,
            "has_referer_attack": len(ref_validation.get("hits", [])) > 0 or len(ref_sig) > 0,
            "has_ua_attack": len(ua_validation.get("hits", [])) > 0 or len(ua_sig) > 0,
            "additional_headers": extra_headers if extra_headers else None,
            "is_error": parsed.status_code >= 500,
            "has_special_char": "SPECIAL_CHAR_INDICATOR" in pattern_validation["hits"],
            "has_sql_keyword": "SQL_KEYWORD_INDICATOR" in pattern_validation["hits"],
            "has_path_traversal": "TRAVERSAL_INDICATOR" in pattern_validation["hits"],
        }

    def _parse_apache_timestamp(self, value: Optional[str]) -> Optional[str]:
        return TimestampNormalizer.to_iso(value)

    def _normalize_log_value(self, value: str) -> str:
        normalized = re.sub(r"\d+", "?", value or "")
        normalized = re.sub(r"[a-zA-Z]+", "?", normalized)
        return normalized

    def _append_normalized_metric(self, metrics: Dict, normalized_log: Optional[Dict[str, object]], limit: int = 500) -> None:
        if not normalized_log:
            return
        metrics["normalized_logs"] = metrics.get("normalized_logs", [])
        metrics["normalized_logs"].append(normalized_log)
        metrics["normalized_logs"] = metrics["normalized_logs"][-limit:]
        metrics["normalized_logs_count"] = metrics.get("normalized_logs_count", 0) + 1

    def analyze_log_line(self, base_url: str, log_line: str) -> Optional[Dict]:
        parsed = self.parse_access_log_line(log_line)
        if not parsed:
            return None

        normalized_target = self._normalize_target(base_url)
        normalized_log = self.normalize_parsed_log(parsed)
        self._ensure_model_loaded()

        if self._is_internal_test_traffic(parsed):
            return {
                "parsed": parsed,
                "normalized": normalized_log,
                "prediction": None,
                "finding": None,
                "ignored": True,
                "ignored_reason": "internal_test_traffic",
            }

        ml = self._predict_request(
            normalized_target,
            parsed.method,
            parsed.request_target,
            parsed.request_body,
            source_ip=parsed.remote_host,
            status_code=parsed.status_code,
            referer=parsed.referer,
            user_agent=parsed.user_agent,
            additional_headers=parsed.additional_headers,
        )

        if not self._is_suspicious_log_event(parsed, ml):
            return {
                "parsed": parsed,
                "normalized": normalized_log,
                "prediction": ml,
                "finding": None,
                "ignored": False,
            }

        detected_owasp = self._owasp_from_log_event(parsed, ml)
        attack_type = self._attack_type_from_log_event(parsed, ml, detected_owasp)
        owasp_category = self._owasp_category_display(detected_owasp)
        classifier = self._classifier_source(parsed, ml, detected_owasp)
        
        attack_stage = self._attack_stage_from_context(parsed, ml, classifier)

        severity = self._severity_from_log_event(parsed, ml, classifier, detected_owasp, attack_stage)
        location = urljoin(normalized_target.rstrip("/") + "/", parsed.request_target.lstrip("/"))
        evidence = [
            f"Stage={attack_stage}",
            f"Source={parsed.remote_host}",
            f"Method={parsed.method}",
            f"Status={parsed.status_code}",
            f"Type={attack_type}",
            f"Category={owasp_category}",
        ]
        if parsed.referer and parsed.referer != "-":
            evidence.append(f"Referer={parsed.referer[:200]}")
        if parsed.user_agent and parsed.user_agent != "-":
            evidence.append(f"UserAgent={parsed.user_agent[:200]}")
        for hdr_name, hdr_val in parsed.additional_headers.items():
            evidence.append(f"HDR_{hdr_name}={hdr_val[:200]}")
        if ml:
            evidence.append(f"Rule={detected_owasp}")
            evidence.append(f"RuleSignal={ml['label']} ({ml['confidence']}%)")
        else:
            evidence.append(f"Rule={detected_owasp}")
        if ml:
            evidence.append(f"RiskScore={ml.get('risk_score', 0)}")
            evidence.append(f"State={ml.get('ip_state', 'NORMAL')}")
            for event in ml.get("events", []):
                evidence.append(f"Signal={event}")
            session_context = ml.get("session_context") or {}
            if session_context:
                evidence.append(
                    "Session="
                    f"{session_context.get('suspicious_requests', 0)}/"
                    f"{session_context.get('total_requests', 0)} suspicious requests, "
                    f"{session_context.get('endpoint_count', 0)} endpoints, "
                    f"{session_context.get('server_errors', 0)} server errors"
                )
            pattern_validation = ml.get("pattern_validation") or {}
            for pattern_hit in pattern_validation.get("hits", []):
                evidence.append(f"Pattern={pattern_hit}")
            # BiLSTM-specific evidence
            if ml.get("bilstm_label"):
                evidence.append(f"BiLSTM={ml['bilstm_label']} ({ml.get('bilstm_confidence', 0):.1f}%)")
            if ml.get("classifier"):
                evidence.append(f"Classifier={ml['classifier']}")
        evidence.append(f"LogFormat={parsed.log_format.title()}")
        # Include a body snippet in evidence when the attack was found in the body
        if parsed.request_body and self._has_attack_marker(parsed.request_body):
            evidence.append(f"Body={parsed.request_body[:300]}")
        evidence.append(f"Raw={parsed.raw_line[:500]}")

        server_label = "Nginx" if parsed.log_format == "nginx" else "Apache"
        code = parsed.status_code
        status_desc_map = {
            200: "succeeded", 201: "succeeded", 204: "succeeded with no content",
            301: "redirected", 302: "redirected",
            400: "rejected the request as a bad request",
            401: "rejected the request (unauthorized)",
            403: "rejected the request (forbidden)",
            404: "rejected the request (not found)",
            405: "rejected the request (method not allowed)",
            500: "caused a server error",
            502: "caused a bad gateway response",
            503: "caused a service unavailable response",
        }
        status_word = status_desc_map.get(code, f"returned HTTP {code}")

        desc_parts = [
            f"A {attack_type} attack was detected in {server_label} traffic from {parsed.remote_host}."
        ]
        if parsed.method in {"POST", "PUT", "PATCH"} and parsed.request_body:
            body_preview = parsed.request_body[:300]
            desc_parts.append(
                f"The {parsed.method} request to `{parsed.request_target}` carried a malicious payload "
                f"in the request body and the server {status_word} (HTTP {code})."
            )
            desc_parts.append(
                f"Body payload: `{body_preview}`."
            )
        elif parsed.additional_headers:
            hdr_details = "; ".join(
                f"{k}: {v[:120]}" for k, v in parsed.additional_headers.items()
            )
            desc_parts.append(
                f"The {parsed.method} request to `{parsed.request_target}` contained a malicious payload "
                f"in a custom header and the server {status_word} (HTTP {code})."
            )
            desc_parts.append(f"Header payload: `{hdr_details}`.")
        elif parsed.referer and parsed.referer != "-" and self._has_attack_marker(parsed.referer):
            desc_parts.append(
                f"The {parsed.method} request to `{parsed.request_target}` carried a malicious payload "
                f"in the Referer header and the server {status_word} (HTTP {code})."
            )
            desc_parts.append(f"Referer payload: `{parsed.referer[:200]}`.")
        elif parsed.user_agent and parsed.user_agent != "-" and self._has_attack_marker(parsed.user_agent):
            desc_parts.append(
                f"The {parsed.method} request to `{parsed.request_target}` carried a malicious payload "
                f"in the User-Agent header and the server {status_word} (HTTP {code})."
            )
            desc_parts.append(f"User-Agent payload: `{parsed.user_agent[:200]}`.")
        else:
            desc_parts.append(
                f"The {parsed.method} request to `{parsed.request_target}` contained suspicious patterns "
                f"in the URL and the server {status_word} (HTTP {code})."
            )

        if owasp_category and attack_type:
            detail_map = {
                "SQL Injection": "This endpoint may be vulnerable to database injection — attackers can read, modify, or delete data through unsanitized input.",
                "Cross-Site Scripting (XSS)": "Attackers may inject client-side scripts into the page, potentially stealing cookies, redirecting users, or defacing the site.",
                "Command Injection": "An attacker may be executing arbitrary operating system commands on the server through the web application.",
                "Path Traversal": "The attacker appears to be navigating outside the web root to access sensitive files like configuration or password stores.",
                "Broken Access Control Probe": "The request targeted a privileged endpoint without proper authorization — this may indicate an attempt to escalate privileges.",
                "Security Misconfiguration": "Exposed internal endpoints or debug interfaces were detected, leaking information about the server environment.",
                "Server-Side Request Forgery (SSRF)": "The request attempts to make the server fetch internal resources, potentially exposing cloud metadata or internal services.",
                "Insecure Deserialization": "A serialized object payload was detected in the request body, which could lead to remote code execution if deserialized unsafely.",
                "XML External Entity (XXE)": "An XML-based attack targeting the server's XML parser — may allow file disclosure or denial of service.",
                "Server-Side Template Injection (SSTI)": "Template syntax in the request suggests an attempt to execute server-side template code.",
                "Mass Assignment / Privilege Escalation": "The request includes unexpected object properties, attempting to modify restricted fields.",
                "Obfuscated Bypass Attempt": "Encoded or obfuscated payloads were detected, attempting to evade security controls.",
                "Brute Force Authentication": "A high volume of login attempts from the same source — this is a credential stuffing or brute-force attack.",
                "Automated Scanning / Flood Activity": "Automated reconnaissance or a flood of requests was detected, often a precursor to a targeted attack.",
                "Sensitive File / Debug Exposure": "Internal configuration files or debug endpoints were accessed, leaking information about the application stack.",
            }
            for key, explanation in detail_map.items():
                if key in attack_type or key.split(" (")[0] in attack_type:
                    desc_parts.append(explanation)
                    break

        source_desc = f"Source IP: {parsed.remote_host}. Endpoint: {parsed.request_target}."
        if parsed.status_code >= 500:
            source_desc += " The request triggered a server-side error, which often indicates the attack payload reached its target successfully."
        elif parsed.status_code >= 400:
            source_desc += " The server rejected the request, but the attempt itself is a security signal that warrants investigation."
        else:
            source_desc += " The server accepted the request, meaning the payload may have been processed — investigate the application logs immediately."

        desc_parts.append(
            f"Recommended action: review the application logs for this request, validate input sanitization on the affected path, "
            f"and check whether any unauthorized data access or system changes occurred around this time."
        )

        description = " ".join(desc_parts)

        model_confidence = self._calibrate_model_confidence(ml.get("confidence", 0) if ml else 0)
        confidence = self._finding_confidence(classifier, model_confidence, attack_stage)
        
        if attack_stage == "Likely Exploitation" and self._has_confirmed_impact_signal(parsed, ml):
            confidence = max(confidence, 80)

        # Behavioral admin login confidence boost
        if classifier == "behavioral" and self._is_admin_login_path(parsed.request_target):
            signal = self._has_admin_login_behavioral_signal(
                parsed.remote_host, parsed.request_target, parsed.status_code, time.time()
            )
            if signal:
                confidence = min(confidence + signal["confidence_boost"], 92)

        if ml:
            session_context = ml.get("session_context") or {}
            session_score = int(session_context.get("score", 0))
            sess_server_errors = int(session_context.get("server_errors", 0))
            rate_events = [e for e in (ml.get("events", []) if ml else []) if "RATE" in str(e)]
            if session_score >= 5 or sess_server_errors >= 3 or rate_events:
                confidence = min(confidence + 10, 92)

        confidence = min(confidence, 95)
        needs_analyst_review = attack_stage != "Likely Exploitation" or confidence < 80

        finding = {
            "owasp": detected_owasp,
            "owasp_category": owasp_category,
            "attack_type": attack_type,
            "attack_stage": attack_stage,
            "severity": severity,
            "title": f"[{attack_stage}] Live Traffic Flagged: {attack_type}",
            "description": description,
            "evidence": " | ".join(evidence),
            "location": location,
            "remediation": self._remediation_for_owasp(detected_owasp),
            "confidence": confidence,
            "classifier": classifier,
            "model_confidence": model_confidence if ml else None,
            "confidence_type": "rule_confidence" if classifier == "rule" else "hybrid_confidence",
            "needs_analyst_review": needs_analyst_review,
        }

        return {
            "parsed": parsed,
            "normalized": normalized_log,
            "prediction": ml,
            "finding": finding,
            "ignored": False,
        }

    def analyze_saved_log_file(self, base_url: str, log_file_path: str, start_position: int = 0) -> Dict:
        results: List[Dict] = []
        if not os.path.exists(log_file_path):
            return {"results": results, "next_position": start_position}

        with open(log_file_path, "r", encoding="utf-8", errors="ignore") as handle:
            handle.seek(start_position)
            for raw_line in handle:
                analyzed = self.analyze_log_line(base_url, raw_line.rstrip("\n"))
                if analyzed:
                    results.append(analyzed)
            next_position = handle.tell()

        return {"results": results, "next_position": next_position}

    def _heuristic_prediction(self, request_target: str, request_body: Optional[str] = None) -> Dict:
        # Rules are detection signals, not high-confidence verdicts.
        # Payload shape alone without behavioral confirmation stays at moderate confidence.
        url_text = self._normalized_detection_text(request_target)
        body_text = self._normalized_detection_text(request_body or "")
        combined = url_text + " " + body_text

        if any(token in combined for token in [
            "union select", "<script", "alert(", " onerror", "' or '1'='1",
            "\" or \"1\"=\"1", "'1--", "'--", "\"--", "sleep(", "benchmark(", "information_schema",
            "cmd=", "exec=", ";cat ", "|id", "$(", "../", "..\\",
        ]) or self._has_sql_injection_marker(combined):
            return {"label_id": 3, "label": "A03-Injection", "confidence": 60.0, "is_malicious": True}

        if self._has_access_control_marker(combined):
            return {"label_id": 1, "label": "A01-BrokenAccessControl", "confidence": 50.0, "is_malicious": True}

        if any(token in combined for token in [
            "url=http://127.0.0.1", "url=http://localhost", "169.254.169.254",
            "metadata.google", "/latest/meta-data", "file://", "gopher://",
        ]):
            return {"label_id": 10, "label": "A10-ServerSideRequestForgery", "confidence": 55.0, "is_malicious": True}

        if any(token in combined for token in [".env", "/debug", "config", "token", "swagger", "phpinfo", ".git/"]):
            return {"label_id": 5, "label": "A05-SecurityMisconfiguration", "confidence": 50.0, "is_malicious": True}

        if body_text:
            if self._has_injection_marker(body_text):
                return {"label_id": 3, "label": "A03-Injection", "confidence": 62.0, "is_malicious": True}
            if self._has_ssrf_marker(body_text):
                return {"label_id": 10, "label": "A10-ServerSideRequestForgery", "confidence": 60.0, "is_malicious": True}
            if self._has_xxe_marker(body_text):
                return {"label_id": 3, "label": "A03-Injection", "confidence": 65.0, "is_malicious": True}
            if self._has_deserialization_marker(body_text):
                return {"label_id": 8, "label": "A08-SoftwareDataIntegrityFailures", "confidence": 58.0, "is_malicious": True}
            if self._has_path_traversal_marker(body_text):
                return {"label_id": 3, "label": "A03-Injection", "confidence": 60.0, "is_malicious": True}
            if self._has_mass_assignment_marker(body_text):
                return {"label_id": 1, "label": "A01-BrokenAccessControl", "confidence": 55.0, "is_malicious": True}

        if len(url_text) > 250 or calculate_entropy(url_text) > 4.8:
            return {"label_id": 9, "label": "A09-SecurityLoggingMonitoringFailures", "confidence": 50.0, "is_malicious": True}

        return {"label_id": 0, "label": "Benign", "confidence": 70.0, "is_malicious": False}

    def _evaluate_rule_prediction(
        self,
        base_url: str,
        method: str,
        request_target: str,
        request_body: Optional[str],
        source_ip: str,
        status_code: int,
        referer: Optional[str] = None,
        user_agent: Optional[str] = None,
        additional_headers: Optional[Dict[str, str]] = None,
    ) -> Dict:
        del base_url  # Reserved for future per-target policy overrides.
        del method
        target_text = unquote(request_target or "")
        body_text = unquote(request_body or "")
        ref_text = unquote(referer or "")
        ua_text = unquote(user_agent or "")
        all_hdr_text = " ".join(
            unquote(v or "") for v in (additional_headers or {}).values()
        ).strip()
        path = urlparse(request_target).path or request_target or "/"
        combined = f"{target_text} {body_text} {ref_text} {ua_text} {all_hdr_text}".strip().lower()
        combined_bi = f"{body_text} {ref_text} {ua_text} {all_hdr_text}".strip().lower()

        signature_hits = self._collect_signature_hits(target_text, combined_bi)
        pattern_validation = self._payload_pattern_validation(target_text, combined_bi)
        base_score = sum(int(hit["score"]) for hit in signature_hits)
        events = [str(hit["event"]) for hit in signature_hits]
        base_score += int(pattern_validation["score"])
        events.extend(str(hit) for hit in pattern_validation["hits"])

        now = time.time()
        self._track_admin_login_attempt(source_ip, path, status_code, now)
        self._track_admin_path_access(source_ip, path, status_code, now)

        admin_probe_signal = self._has_admin_probe_behavioral_signal(source_ip, path, now)
        if admin_probe_signal:
            if not any(hit["event"] == "ACCESS_CONTROL_PROBE" for hit in signature_hits):
                signature_hits.append({"label": "A01-BrokenAccessControl", "score": 5, "event": "ACCESS_CONTROL_PROBE"})

        rate_event, rate_score = self._rate_signal(source_ip, path, status_code, now)
        if rate_event:
            events.append(rate_event)
            base_score += rate_score

        session_context = self._update_session_profile(
            source_ip=source_ip,
            path=path,
            request_target=target_text,
            status_code=status_code,
            signature_hits=signature_hits,
            pattern_hits=pattern_validation["hits"],
            now=now,
        )
        for session_event in session_context["events"]:
            if session_event not in events:
                events.append(session_event)
        base_score += int(session_context["score"])

        context_multiplier = self._context_risk_multiplier(path)
        previous_state = self.ip_state.get(source_ip, "NORMAL")
        current_state = self._update_state(source_ip, signature_hits, rate_event, path)
        state_multiplier = {"NORMAL": 1.0, "PROBING": 1.25, "ATTACKING": 1.6, "ESCALATED": 2.0}.get(current_state, 1.0)

        risk_score = int(round(base_score * context_multiplier * state_multiplier))
        if not signature_hits and self._has_bypass_obfuscation_marker(combined):
            events.append("BYPASS_OBFUSCATION")
            risk_score = max(risk_score, int(round(7 * context_multiplier * state_multiplier)))

        label = self._label_from_signature_hits(signature_hits, target_text, body_text)
        is_malicious = risk_score >= 8 or label != "Benign"
        # Rule-only confidence: rules are detection signals, not verdicts.
        # Confidence rises with risk_score but requires behavioral confirmation to go high.
        confidence = min(80, max(15, 25 + risk_score * 1.5))
        if is_malicious and not signature_hits and session_context["score"] < 4:
            confidence = min(confidence, 45)

        if not is_malicious and self._looks_like_normal_browser_path(path) and not self._has_bypass_obfuscation_marker(combined):
            confidence = 70

        return {
            "label_id": self._label_id_for_name(label),
            "label": label,
            "confidence": confidence,
            "request_text": combined or target_text or "/",
            "is_malicious": is_malicious,
            "risk_score": risk_score,
            "events": events,
            "ip_state": current_state,
            "prior_state": previous_state,
            "session_context": session_context,
            "pattern_validation": pattern_validation,
            "confidence_type": "rule_confidence",
            "needs_analyst_review": bool(is_malicious and not signature_hits and session_context["score"] < 4),
        }

    def _payload_pattern_validation(self, request_target: str, request_body: str) -> Dict[str, object]:
        """Cheap request-level validation used to support or discount model output.

        Strong attack signatures are handled by _collect_signature_hits. This
        helper captures weaker indicators such as a lone semicolon without
        letting them become high-confidence findings by themselves.
        """
        decoded = self._normalized_detection_text(f"{request_target} {request_body}".strip())
        hits: List[str] = []
        score = 0

        weak_tokens = [";", "'", "\"", "--", "/*", "*/"]
        if any(token in decoded for token in weak_tokens):
            hits.append("SPECIAL_CHAR_INDICATOR")
            score += 1

        keyword_patterns = [
            r"\bunion\b",
            r"\bselect\b",
            r"\bdrop\b",
            r"\binformation_schema\b",
            r"\bor\s+1\s*=\s*1\b",
            r"\band\s+1\s*=\s*1\b",
        ]
        if any(re.search(pattern, decoded) for pattern in keyword_patterns):
            hits.append("SQL_KEYWORD_INDICATOR")
            score += 3

        traversal_tokens = ["../", "..\\", "/etc/passwd", "/etc/shadow", "c:\\windows", "boot.ini"]
        if any(token in decoded for token in traversal_tokens):
            hits.append("TRAVERSAL_INDICATOR")
            score += 3

        return {"hits": hits, "score": score}

    def _update_session_profile(
        self,
        source_ip: str,
        path: str,
        request_target: str,
        status_code: int,
        signature_hits: List[Dict[str, object]],
        pattern_hits: List[str],
        now: float,
    ) -> Dict[str, object]:
        window_seconds = 300
        profile = self.ip_session_profiles.setdefault(
            source_ip,
            {
                "events": [],
                "endpoints": {},
                "status_counts": {},
                "suspicious_count": 0,
                "first_seen": now,
                "last_seen": now,
            },
        )

        events = list(profile.get("events", []))
        cutoff = now - window_seconds
        events = [event for event in events if float(event.get("ts", 0)) >= cutoff]

        suspicious = bool(signature_hits or pattern_hits)
        event = {
            "ts": now,
            "path": path or "/",
            "status": int(status_code or 0),
            "suspicious": suspicious,
            "item_id": self._extract_numeric_probe_id(request_target),
        }
        events.append(event)
        profile["events"] = events
        profile["first_seen"] = min(float(profile.get("first_seen", now)), now)
        profile["last_seen"] = now

        endpoints = {}
        status_counts: Dict[str, int] = {}
        suspicious_count = 0
        recent_ids: List[int] = []
        for item in events:
            item_path = str(item.get("path") or "/")
            endpoints[item_path] = endpoints.get(item_path, 0) + 1
            status_key = str(int(item.get("status") or 0))
            status_counts[status_key] = status_counts.get(status_key, 0) + 1
            if item.get("suspicious"):
                suspicious_count += 1
            item_id = item.get("item_id")
            if isinstance(item_id, int):
                recent_ids.append(item_id)

        total_requests = len(events)
        endpoint_count = len(endpoints)
        server_errors = sum(count for code, count in status_counts.items() if code.startswith("5"))
        blocked_or_missing = sum(count for code, count in status_counts.items() if code in {"403", "404"})
        sequential_probe = self._has_sequential_probe_ids(recent_ids)

        session_events: List[str] = []
        score = 0
        if suspicious_count >= 20:
            session_events.append("AUTOMATED_SCAN_BURST")
            score += 8
        elif suspicious_count >= 5:
            session_events.append("SUSPICIOUS_REQUEST_BURST")
            score += 5

        if endpoint_count >= 12 and total_requests >= 20:
            session_events.append("WIDE_ENDPOINT_COVERAGE")
            score += 4
        elif endpoint_count >= 6 and total_requests >= 10:
            session_events.append("ENDPOINT_DIVERSITY")
            score += 2

        if server_errors >= 5 or (total_requests >= 10 and server_errors / total_requests >= 0.35):
            session_events.append("SERVER_ERROR_CLUSTER")
            score += 4
        if blocked_or_missing >= 8:
            session_events.append("DISCOVERY_RESPONSE_CLUSTER")
            score += 2
        if sequential_probe:
            session_events.append("SEQUENTIAL_PARAMETER_PROBING")
            score += 3

        profile["endpoints"] = endpoints
        profile["status_counts"] = status_counts
        profile["suspicious_count"] = suspicious_count

        return {
            "window_seconds": window_seconds,
            "total_requests": total_requests,
            "suspicious_requests": suspicious_count,
            "endpoint_count": endpoint_count,
            "server_errors": server_errors,
            "blocked_or_missing": blocked_or_missing,
            "events": session_events,
            "score": score,
        }

    def _extract_numeric_probe_id(self, request_target: str) -> Optional[int]:
        match = re.search(r"(?:[?&](?:id|item|page|user|uid|product)=|/)(\d{1,9})(?:\D|$)", request_target or "")
        if not match:
            return None
        try:
            return int(match.group(1))
        except Exception:
            return None

    def _has_sequential_probe_ids(self, values: List[int]) -> bool:
        if len(values) < 3:
            return False
        unique_values = sorted(set(values[-12:]))
        run = 1
        for previous, current in zip(unique_values, unique_values[1:]):
            if current == previous + 1:
                run += 1
                if run >= 3:
                    return True
            else:
                run = 1
        return False

    def _decode_detection_variants(self, text: str) -> List[str]:
        seed = text or ""
        queue = [seed]
        variants: List[str] = []
        seen = set()

        while queue and len(seen) < 24:
            current = queue.pop(0)
            if current in seen:
                continue
            seen.add(current)
            variants.append(current)

            transformed = []
            transformed.append(unquote(current))
            transformed.append(unquote_plus(current))
            transformed.append(html.unescape(current))

            try:
                transformed.append(bytes(current, "utf-8").decode("unicode_escape"))
            except Exception:
                pass

            compact = re.sub(r"\s+", "", current or "")
            if len(compact) >= 8 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
                padded = compact + "=" * ((4 - len(compact) % 4) % 4)
                for decoder in (base64.b64decode, base64.urlsafe_b64decode):
                    try:
                        decoded_bytes = decoder(padded)
                        decoded_text = decoded_bytes.decode("utf-8", errors="ignore")
                        if decoded_text and any(ch.isprintable() for ch in decoded_text):
                            transformed.append(decoded_text)
                    except Exception:
                        pass

            for item in transformed:
                if item and item not in seen and item != current:
                    queue.append(item)

        return variants

    def _normalized_detection_text(self, text: str) -> str:
        variants = self._decode_detection_variants(text)
        normalized = []
        seen = set()
        for item in variants:
            lowered = (item or "").lower()
            if lowered and lowered not in seen:
                seen.add(lowered)
                normalized.append(lowered)
        return " ".join(normalized)

    def _collect_signature_hits(self, request_target: str, request_body: str) -> List[Dict[str, object]]:
        hits: List[Dict[str, object]] = []
        combined = f"{request_target} {request_body}".strip().lower()
        body = (request_body or "").lower()

        if self._has_sql_injection_marker(combined):
            hits.append({"label": "A03-Injection", "score": 6, "event": "SQLI_SIGNATURE"})
        if self._has_xss_marker(combined):
            hits.append({"label": "A03-Injection", "score": 6, "event": "XSS_SIGNATURE"})
        if self._has_command_injection_marker(combined):
            hits.append({"label": "A03-Injection", "score": 7, "event": "COMMAND_INJECTION"})
        if self._has_path_traversal_marker(combined):
            hits.append({"label": "A03-Injection", "score": 7, "event": "PATH_TRAVERSAL"})
        if self._has_ssrf_marker(combined):
            hits.append({"label": "A10-ServerSideRequestForgery", "score": 7, "event": "SSRF_SIGNATURE"})
        if self._has_misconfiguration_marker(combined):
            misconfig_score = 7 if self._is_sensitive_misconfiguration_target(combined) else 5
            hits.append({"label": "A05-SecurityMisconfiguration", "score": misconfig_score, "event": "SENSITIVE_PROBE"})
        if self._has_access_control_marker(combined):
            hits.append({"label": "A01-BrokenAccessControl", "score": 5, "event": "ACCESS_CONTROL_PROBE"})
        if self._has_xxe_marker(body):
            hits.append({"label": "A03-Injection", "score": 7, "event": "XXE_SIGNATURE"})
        if self._has_deserialization_marker(body):
            hits.append({"label": "A08-SoftwareDataIntegrityFailures", "score": 7, "event": "DESERIALIZATION_SIGNATURE"})
        if self._has_mass_assignment_marker(body):
            hits.append({"label": "A01-BrokenAccessControl", "score": 5, "event": "MASS_ASSIGNMENT"})
        if self._has_template_injection_marker(combined):
            hits.append({"label": "A03-Injection", "score": 6, "event": "SSTI_SIGNATURE"})
        if self._has_bypass_obfuscation_marker(combined):
            hits.append({"label": "A09-SecurityLoggingMonitoringFailures", "score": 4, "event": "BYPASS_OBFUSCATION"})
        return hits

    def _rate_signal(self, source_ip: str, path: str, status_code: int, now: float) -> tuple[Optional[str], int]:
        request_times = self.ip_request_times.setdefault(source_ip, [])
        request_times.append(now)
        minute_cutoff = now - 60
        ten_second_cutoff = now - 10
        request_times[:] = [ts for ts in request_times if ts >= minute_cutoff]

        failed_logins = self.ip_failed_login_times.setdefault(source_ip, [])
        lower_path = (path or "").lower()
        if any(marker in lower_path for marker in ["/login", "/signin", "/auth"]) and status_code in {401, 403}:
            failed_logins.append(now)
        failed_logins[:] = [ts for ts in failed_logins if ts >= minute_cutoff]

        if len(failed_logins) >= 10:
            return "BRUTE_FORCE_RATE", 7
        if sum(1 for ts in request_times if ts >= ten_second_cutoff) > 30:
            return "HIGH_RATE_ATTACK", 6
        if len(request_times) > 100:
            return "FLOOD_RATE", 5
        return None, 0

    def _is_admin_login_path(self, path: str) -> bool:
        lower = (path or "").lower()
        return any(marker in lower for marker in ["/admin/login", "/admin/auth", "/admin/signin"])

    def _track_admin_login_attempt(self, source_ip: str, path: str, status_code: int, now: float) -> None:
        if not self._is_admin_login_path(path):
            return
        attempts = self.ip_admin_login_attempts.setdefault(source_ip, [])
        attempts.append((now, status_code))
        cutoff = now - 60
        self.ip_admin_login_attempts[source_ip] = [(t, s) for t, s in attempts if t >= cutoff]

    def _has_admin_login_behavioral_signal(self, source_ip: str, path: str, status_code: int, now: float) -> Optional[Dict]:
        if not self._is_admin_login_path(path):
            return None
        attempts = self.ip_admin_login_attempts.get(source_ip, [])
        fresh_attempts = [(t, s) for t, s in attempts if t >= now - 60]
        count = len(fresh_attempts)
        if count < 3 and count <= 1:
            return None
        failed_before_success = False
        for ts, sc in fresh_attempts:
            if sc in {401, 403} and status_code == 200 and now - ts < 30:
                failed_before_success = True
                break
        if count >= 5:
            return {"reason": "excessive_admin_login_attempts", "attempts": count, "confidence_boost": 25}
        if failed_before_success:
            return {"reason": "failed_login_then_success", "attempts": count, "confidence_boost": 20}
        if count >= 3:
            return {"reason": "repeated_admin_login_attempts", "attempts": count, "confidence_boost": 15}
        return None

    def _is_admin_probe_path(self, path: str) -> bool:
        lower = path.lower()
        return "/admin" in lower or "/administrator" in lower

    def _track_admin_path_access(self, source_ip: str, path: str, status_code: int, now: float) -> None:
        if not self._is_admin_probe_path(path):
            return
        cutoff = now - 60
        entries = self.ip_admin_path_access.setdefault(source_ip, [])
        entries.append((now, path, status_code))
        self.ip_admin_path_access[source_ip] = [(t, p, s) for t, p, s in entries if t >= cutoff]

    def _has_admin_probe_behavioral_signal(self, source_ip: str, path: str, now: float) -> Optional[Dict]:
        if not self._is_admin_probe_path(path):
            return None
        entries = self.ip_admin_path_access.get(source_ip, [])
        fresh = [(t, p, s) for t, p, s in entries if t >= now - 60]
        if len(fresh) < 2:
            return None
        unique_paths = set(p for _, p, _ in fresh)
        if len(unique_paths) >= 3:
            return {"reason": "multiple_admin_paths_probed", "paths": len(unique_paths), "confidence_boost": 20}
        if len(fresh) >= 3:
            return {"reason": "repeated_admin_access", "attempts": len(fresh), "confidence_boost": 15}
        return None

    def _update_state(
        self,
        source_ip: str,
        signature_hits: List[Dict[str, object]],
        rate_event: Optional[str],
        path: str,
    ) -> str:
        state = self.ip_state.get(source_ip, "NORMAL")
        counters = self.ip_signal_counts.setdefault(source_ip, {})
        hit_labels = {str(hit["label"]) for hit in signature_hits}
        hit_events = {str(hit["event"]) for hit in signature_hits}
        lower_path = (path or "").lower()

        if any(marker in lower_path for marker in ["/.env", "/.git", "/server-status", "/debug"]) and state == "NORMAL":
            state = "PROBING"

        if {"A03-Injection", "A08-SoftwareDataIntegrityFailures", "A10-ServerSideRequestForgery"} & hit_labels:
            counters["active_attack"] = counters.get("active_attack", 0) + 1
            if state == "NORMAL":
                state = "PROBING"
            elif state == "PROBING":
                state = "ATTACKING"
            else:
                state = "ESCALATED"
        elif {"SENSITIVE_PROBE", "ACCESS_CONTROL_PROBE"} & hit_events:
            counters["probing"] = counters.get("probing", 0) + 1
            if state == "NORMAL":
                state = "PROBING"
            elif counters["probing"] >= 3:
                state = "ATTACKING"

        if rate_event:
            counters["rate"] = counters.get("rate", 0) + 1
            if rate_event == "BRUTE_FORCE_RATE":
                state = "ATTACKING" if state in {"NORMAL", "PROBING"} else "ESCALATED"
            elif counters["rate"] >= 2 and state == "ATTACKING":
                state = "ESCALATED"
            elif state == "NORMAL":
                state = "PROBING"

        self.ip_state[source_ip] = state
        return state

    def _context_risk_multiplier(self, path: str) -> float:
        lower_path = (path or "/").lower()
        multiplier = 1.0
        for marker, marker_multiplier in self._context_multipliers.items():
            if marker in lower_path:
                multiplier = max(multiplier, marker_multiplier)
        return multiplier

    def _label_from_signature_hits(self, signature_hits: List[Dict[str, object]], request_target: str, request_body: str) -> str:
        if signature_hits:
            strongest = max(signature_hits, key=lambda hit: int(hit["score"]))
            return str(strongest["label"])
        fallback = self._heuristic_prediction(request_target, request_body)
        return str(fallback["label"]) if fallback.get("is_malicious") else "Benign"

    def _label_id_for_name(self, label: str) -> int:
        label_map = {
            "Benign": 0,
            "A01-BrokenAccessControl": 1,
            "A02-CryptographicFailures": 2,
            "A03-Injection": 3,
            "A04-InsecureDesign": 4,
            "A05-SecurityMisconfiguration": 5,
            "A06-VulnerableOutdatedComponents": 6,
            "A07-IdentificationAuthFailures": 7,
            "A08-SoftwareDataIntegrityFailures": 8,
            "A09-SecurityLoggingMonitoringFailures": 9,
            "A10-ServerSideRequestForgery": 10,
        }
        return label_map.get(label, 9)

    def _has_bypass_obfuscation_marker(self, text: str) -> bool:
        decoded = self._normalized_detection_text(text)
        patterns = [
            r"%25(?:2e|2f|5c)",
            r"%2f%2e%2e|%252f|%255c|%2500",
            r"/\*\*/",
            r"u\s*n\s*i\s*o\s*n(?:/\*.*?\*/|\s|%0a|%09|%0d)+s\s*e\s*l\s*e\s*c\s*t",
            r"&#x0*3c;script|&#60;script",
            r"%3c%73%63%72%69%70%74",
            r"\.\.%c0%af|\.\.%c1%9c",
            r"(?:\bor\b|\band\b)(?:/\*.*?\*/|\s|%0a|%09|%0d)+\d+=\d+",
            r"\\x3cscript|\\u003cscript",
            r"base64,phnjcmlwd",
        ]
        return any(re.search(pattern, decoded) for pattern in patterns)

    def _looks_like_normal_browser_path(self, path: str) -> bool:
        lowered = (path or "").lower()
        return bool(re.search(r"(^/$|/[^/?#]+\.(html?|css|js|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|map)$)", lowered))

    def _is_internal_test_traffic(self, parsed: ParsedAccessLog) -> bool:
        user_agent = (parsed.user_agent or "").lower()
        request_target = (parsed.request_target or "").lower()
        decoded_target = unquote(request_target)

        if "python-requests" not in user_agent:
            return False

        # Ignore traffic generated by the old active scanner if an older process is still running.
        known_internal_targets = {
            "/search?q=' or '1'='1",
            "/search?q=<script>alert(1)</script>",
            "/proxy?url=http://127.0.0.1:80",
            "/.env",
            "/admin",
            "/debug?trace=true",
        }
        return any(
            request_target.endswith(target) or decoded_target.endswith(target)
            for target in known_internal_targets
        )

    def _is_suspicious_log_event(self, parsed: ParsedAccessLog, ml: Optional[Dict]) -> bool:
        if self._has_attack_marker(parsed.request_target):
            return True
        # Check POST/PUT/PATCH body for attack markers and body-specific patterns
        if parsed.request_body:
            if self._has_attack_marker(parsed.request_body):
                return True
            if parsed.method in {"POST", "PUT", "PATCH"}:
                if (self._has_mass_assignment_marker(parsed.request_body)
                        or self._has_xxe_marker(parsed.request_body)
                        or self._has_deserialization_marker(parsed.request_body)
                        or self._has_path_traversal_marker(parsed.request_body)
                        or self._has_template_injection_marker(parsed.request_body)):
                    return True
        # Check headers (referer, user_agent, additional_headers) for attack markers
        if parsed.referer and parsed.referer != "-" and self._has_attack_marker(parsed.referer):
            return True
        if parsed.user_agent and parsed.user_agent != "-" and self._has_attack_marker(parsed.user_agent):
            return True
        for hdr_val in parsed.additional_headers.values():
            if self._has_attack_marker(hdr_val):
                return True
        # ML-based detection: respect the rule engine verdict
        if ml and ml.get("is_malicious") and ml.get("risk_score", 0) >= 8:
            return True
        # Behavioral detection for admin login paths
        if self._is_admin_login_path(parsed.request_target):
            signal = self._has_admin_login_behavioral_signal(
                parsed.remote_host, parsed.request_target, parsed.status_code, time.time()
            )
            if signal:
                return True
        if self._is_admin_probe_path(parsed.request_target):
            now = time.time()
            self._track_admin_path_access(parsed.remote_host, parsed.request_target, parsed.status_code, now)
            if self._has_admin_probe_behavioral_signal(parsed.remote_host, parsed.request_target, now):
                return True
        if self._looks_like_normal_browser_request(parsed):
            return False
        if self._is_low_signal_navigation(parsed):
            return False
        # BiLSTM-only detections: treat as suspicious when model is confident (≥65%)
        # and corroborated by payload patterns or session context.
        if ml and ml.get("classifier") in {"bilstm", "bilstm_only"} and ml.get("is_malicious"):
            return True
        return False

    def _classifier_source(self, parsed: ParsedAccessLog, ml: Optional[Dict], detected_owasp: str) -> str:
        # Respect classifier already set by the fusion step.
        if ml:
            fused_classifier = ml.get("classifier", "")
            if fused_classifier in {"hybrid", "hybrid_agreement", "bilstm", "bilstm_only", "rule_override"}:
                return fused_classifier

        url_has_marker = self._has_attack_marker(parsed.request_target)
        body_has_marker = bool(parsed.request_body and self._has_attack_marker(parsed.request_body))
        if url_has_marker or body_has_marker:
            return "rule"
        if self._is_admin_login_path(parsed.request_target):
            return "behavioral"
        if ml and ml.get("label") == detected_owasp and ml.get("label") != "Benign":
            return "hybrid"
        return "rule"

    def _owasp_from_log_event(self, parsed: ParsedAccessLog, ml: Optional[Dict]) -> str:
        url_text = self._normalized_detection_text(parsed.request_target)
        body_text = self._normalized_detection_text(parsed.request_body or "")
        combined = url_text + " " + body_text
        # Include headers in combined text for OWASP classification
        if parsed.referer and parsed.referer != "-":
            combined += " " + self._normalized_detection_text(parsed.referer)
        if parsed.user_agent and parsed.user_agent != "-":
            combined += " " + self._normalized_detection_text(parsed.user_agent)
        for hdr_val in parsed.additional_headers.values():
            combined += " " + self._normalized_detection_text(hdr_val)

        if any(token in combined for token in ["union select", "<script", "alert(", "onerror=", "' or '1'='1", "'1--", "'--", "\"--"]) or self._has_sql_injection_marker(combined):
            return "A03-Injection"
        if self._has_xxe_marker(body_text):
            return "A03-Injection"
        if self._has_deserialization_marker(body_text):
            return "A08-SoftwareDataIntegrityFailures"
        if any(token in combined for token in ["url=http://127.0.0.1", "url=http://localhost", "169.254.169.254", "/latest/meta-data", "metadata", "file://", "gopher://"]):
            return "A10-ServerSideRequestForgery"
        if self._has_mass_assignment_marker(body_text):
            return "A01-BrokenAccessControl"
        if self._has_access_control_marker(combined):
            return "A01-BrokenAccessControl"
        if self._has_misconfiguration_marker(combined):
            return "A05-SecurityMisconfiguration"
        # Prototype pollution detection
        if "__proto__" in (parsed.request_body or "") or "constructor[prototype]" in (parsed.request_body or "").lower():
            return "A01-BrokenAccessControl"
        if ml and ml.get("label") and ml["label"] != "Benign":
            return ml["label"]
        # Behavioral admin login detection
        if self._is_admin_login_path(parsed.request_target):
            signal = self._has_admin_login_behavioral_signal(
                parsed.remote_host, parsed.request_target, parsed.status_code, time.time()
            )
            if signal:
                return "A01-BrokenAccessControl"
        if self._is_admin_probe_path(parsed.request_target):
            now = time.time()
            self._track_admin_path_access(parsed.remote_host, parsed.request_target, parsed.status_code, now)
            if self._has_admin_probe_behavioral_signal(parsed.remote_host, parsed.request_target, now):
                return "A01-BrokenAccessControl"
        return "A09-SecurityLoggingMonitoringFailures"

    def _owasp_category_display(self, label: str) -> str:
        mapping = {
            "A01-BrokenAccessControl": "Broken Access Control",
            "A02-CryptographicFailures": "Cryptographic Failures",
            "A03-Injection": "Injection",
            "A04-InsecureDesign": "Insecure Design",
            "A05-SecurityMisconfiguration": "Security Misconfiguration",
            "A06-VulnerableOutdatedComponents": "Software Supply Chain Failures",
            "A07-IdentificationAuthFailures": "Authentication Failures",
            "A08-SoftwareDataIntegrityFailures": "Software or Data Integrity Failures",
            "A09-SecurityLoggingMonitoringFailures": "Security Logging & Alerting Failures",
            "A10-ServerSideRequestForgery": "Insecure Design",
        }
        return mapping.get(label, label)

    def _attack_type_from_log_event(self, parsed: ParsedAccessLog, ml: Optional[Dict], detected_owasp: str) -> str:
        target_text = self._normalized_detection_text(parsed.request_target)
        body_text = self._normalized_detection_text(parsed.request_body or "")
        combined = f"{target_text} {body_text}".strip()
        # Include headers in combined text for attack type classification
        if parsed.referer and parsed.referer != "-":
            combined += " " + self._normalized_detection_text(parsed.referer)
        if parsed.user_agent and parsed.user_agent != "-":
            combined += " " + self._normalized_detection_text(parsed.user_agent)
        for hdr_val in parsed.additional_headers.values():
            combined += " " + self._normalized_detection_text(hdr_val)
        events = set((ml or {}).get("events", []))

        if self._is_admin_login_path(parsed.request_target):
            signal = self._has_admin_login_behavioral_signal(
                parsed.remote_host, parsed.request_target, parsed.status_code, time.time()
            )
            if signal:
                attempts = signal["attempts"]
                if signal["reason"] == "excessive_admin_login_attempts":
                    return f"Excessive Admin Login Attempts ({attempts}x)"
                if signal["reason"] == "failed_login_then_success":
                    return "Admin Login Bypass Attempt"
                return f"Repeated Admin Login Attempts ({attempts}x)"

        # Body-first: for POST/PUT/PATCH, prefer body markers over URL markers
        # because the body is the primary attack vector (e.g., cmd= in body should
        # take priority over a reflected XSS marker in the URL query string)
        if parsed.method in {"POST", "PUT", "PATCH"} and parsed.request_body:
            if self._has_xxe_marker(body_text):
                return "XML External Entity (XXE)"
            if self._has_command_injection_marker(body_text):
                return "Command Injection"
            if self._has_deserialization_marker(body_text):
                return "Insecure Deserialization"
            if self._has_template_injection_marker(body_text):
                return "Server-Side Template Injection (SSTI)"
            if self._has_mass_assignment_marker(body_text):
                return "Mass Assignment / Privilege Escalation"
            if "__proto__" in parsed.request_body or "constructor[prototype]" in parsed.request_body.lower():
                return "Prototype Pollution / Mass Assignment"
            if self._has_ssrf_marker(body_text):
                return "Server-Side Request Forgery (SSRF)"
            if self._has_sql_injection_marker(body_text):
                return "SQL Injection"
            if self._has_xss_marker(body_text):
                return "Cross-Site Scripting (XSS)"
            if self._has_path_traversal_marker(body_text):
                return "Path Traversal"

        # Combined checks (URL + body + headers) for attacks not caught above
        if self._has_sql_injection_marker(combined):
            return "SQL Injection"
        if self._has_xss_marker(combined):
            return "Cross-Site Scripting (XSS)"
        if self._has_command_injection_marker(combined):
            return "Command Injection"
        if self._has_path_traversal_marker(combined):
            return "Path Traversal"
        if self._has_xxe_marker(body_text):
            return "XML External Entity (XXE)"
        if self._has_deserialization_marker(body_text):
            return "Insecure Deserialization"
        if self._has_template_injection_marker(combined):
            return "Server-Side Template Injection (SSTI)"
        if self._has_ssrf_marker(combined):
            return "Server-Side Request Forgery (SSRF)"
        if self._has_mass_assignment_marker(body_text):
            return "Mass Assignment / Privilege Escalation"
        if "__proto__" in (parsed.request_body or "") or "constructor[prototype]" in (parsed.request_body or "").lower():
            return "Prototype Pollution / Mass Assignment"
        if self._has_access_control_marker(combined):
            return "Broken Access Control Probe"
        if self._is_sensitive_misconfiguration_target(combined):
            return "Sensitive File / Debug Exposure"
        if self._has_misconfiguration_marker(combined):
            return "Security Misconfiguration"
        if "BRUTE_FORCE_RATE" in events:
            return "Brute Force Authentication"
        if "HIGH_RATE_ATTACK" in events or "FLOOD_RATE" in events:
            return "Automated Scanning / Flood Activity"
        if "BYPASS_OBFUSCATION" in events:
            return "Obfuscated Bypass Attempt"

        # Trained classifier class (8-way OWASP-oriented model)
        if ml:
            bn = ml.get("bilstm_label")
            if bn and bn != "Normal":
                bilstm_attack = {
                    "Injection": "SQL Injection / Injection",
                    "XSS": "Cross-Site Scripting (XSS)",
                    "PathTraversal": "Path Traversal",
                    "AuthFailure": "Authentication Failure",
                    "SSRF": "Server-Side Request Forgery (SSRF)",
                    "CommandInjection": "Command Injection",
                    "Scanner": "Automated Scanner / Reconnaissance",
                }
                if bn in bilstm_attack:
                    return bilstm_attack[bn]

        fallback = {
            "A01-BrokenAccessControl": "Broken Access Control",
            "A02-CryptographicFailures": "Cryptographic Failure",
            "A03-Injection": "Injection",
            "A04-InsecureDesign": "Insecure Design",
            "A05-SecurityMisconfiguration": "Security Misconfiguration",
            "A06-VulnerableOutdatedComponents": "Software Supply Chain Failure",
            "A07-IdentificationAuthFailures": "Authentication Failure",
            "A08-SoftwareDataIntegrityFailures": "Software or Data Integrity Failure",
            "A09-SecurityLoggingMonitoringFailures": "Security Logging & Alerting Failure",
            "A10-ServerSideRequestForgery": "Server-Side Request Forgery (SSRF)",
        }
        return fallback.get(detected_owasp, detected_owasp)

    def _attack_stage_from_context(self, parsed: ParsedAccessLog, ml: Optional[Dict], classifier: str) -> str:
        target_text = self._normalized_detection_text(parsed.request_target)
        body_text = self._normalized_detection_text(parsed.request_body or "")
        combined = f"{target_text} {body_text}".strip()

        if parsed.status_code >= 500:
            return "Likely Exploitation"

        if ml and ml.get("is_malicious"):
            ml_confidence = ml.get("confidence", 0)
            if ml_confidence >= 80:
                return "Likely Exploitation"
            elif ml_confidence >= 60:
                return "Attack Attempt"

        if classifier in {"hybrid", "hybrid_agreement", "bilstm", "bilstm_only"}:
            return "Attack Attempt"

        session_context = ml.get("session_context") or {} if ml else {}
        suspicious_count = int(session_context.get("suspicious_requests", 0))
        server_errors = int(session_context.get("server_errors", 0))
        rate_events = [e for e in (ml.get("events", []) if ml else []) if "RATE" in str(e)]

        has_strong_attack = (
            self._has_sql_injection_marker(combined)
            or self._has_xss_marker(combined)
            or self._has_command_injection_marker(combined)
            or self._has_ssrf_marker(combined)
        )

        if has_strong_attack:
            if suspicious_count >= 3 or server_errors >= 2 or rate_events:
                return "Attack Attempt"
            return "Suspicious Request"

        if self._has_access_control_marker(combined) or self._has_misconfiguration_marker(combined):
            if suspicious_count >= 5 or server_errors >= 3:
                return "Attack Attempt"
            return "Suspicious Request"

        # Behavioral admin login escalation
        if classifier == "behavioral" and self._is_admin_login_path(parsed.request_target):
            signal = self._has_admin_login_behavioral_signal(
                parsed.remote_host, parsed.request_target, parsed.status_code, time.time()
            )
            if signal and signal["attempts"] >= 5:
                return "Attack Attempt"
            return "Suspicious Request"

        return "Suspicious Request"

    def _has_confirmed_impact_signal(self, parsed: ParsedAccessLog, ml: Optional[Dict]) -> bool:
        if parsed.status_code >= 500:
            return True

        if ml and ml.get("is_malicious") and ml.get("confidence", 0) >= 90:
            return True

        target_text = self._normalized_detection_text(parsed.request_target)
        body_text = self._normalized_detection_text(parsed.request_body or "")
        combined = f"{target_text} {body_text}".strip()

        if parsed.status_code < 400 and self._has_attack_marker(combined):
            return True

        return False

    def _normalize_ml_label(self, label: str, request_target: str, request_body: Optional[str] = None) -> str:
        if not label:
            return "A09-SecurityLoggingMonitoringFailures"
        safe_label = label.strip()
        # For request-log inference, these families are frequently over-predicted.
        if safe_label in {"A02-CryptographicFailures", "A04-InsecureDesign", "A06-VulnerableOutdatedComponents"}:
            return "A09-SecurityLoggingMonitoringFailures"
        if safe_label == "A07-IdentificationAuthFailures":
            target = unquote(request_target or "").lower()
            body = unquote(request_body or "").lower()
            auth_markers = ["login", "password", "passwd", "otp", "mfa", "auth", "token"]
            if not any(m in target or m in body for m in auth_markers):
                return "A03-Injection" if self._has_injection_marker(target) or self._has_injection_marker(body) else "A09-SecurityLoggingMonitoringFailures"
        return safe_label

    def _calibrate_model_confidence(self, raw_confidence: float) -> int:
        try:
            value = float(raw_confidence)
        except Exception:
            value = 0.0
        return max(35, min(int(round(value)), 95))

    def _finding_confidence(self, classifier: str, model_confidence: int, attack_stage: str) -> int:
        if classifier in {"hybrid", "hybrid_agreement"}:
            # Both rule engine and BiLSTM agree
            if attack_stage == "Likely Exploitation":
                return max(85, min(model_confidence + 10, 95))
            elif attack_stage == "Attack Attempt":
                return max(70, min(model_confidence, 88))
            return max(50, min(model_confidence, 75))
            
        if classifier in {"bilstm", "bilstm_only"}:
            # BiLSTM-only detection
            if attack_stage == "Likely Exploitation":
                return max(75, min(model_confidence + 5, 92))
            elif attack_stage == "Attack Attempt":
                return max(60, min(model_confidence, 85))
            return max(40, min(model_confidence, 65))
            
        if classifier == "rule_override":
            # Rules fired but BiLSTM said clean
            if attack_stage == "Likely Exploitation":
                return max(65, min(model_confidence, 85))
            return max(40, min(model_confidence, 65))
            
        if classifier == "rule":
            # Rule-only without model/behavioral confirmation: lower caps
            if attack_stage == "Likely Exploitation":
                return max(65, min(model_confidence + 10, 88))
            elif attack_stage == "Attack Attempt":
                return max(45, min(model_confidence + 3, 72))
            return max(15, min(model_confidence, 42))
            
        return max(30, min(model_confidence, 92))

    def _has_attack_marker(self, text: str) -> bool:
        """Check any text (URL path, query string, or request body) for attack markers."""
        decoded = self._normalized_detection_text(text)
        if any(token in decoded for token in ["/login", "/signin", "/auth", "/logout", "/forgot", "/register", "/password", "/admin", "/administrator"]):
            return False
        attack_markers = [
            "union select", "<script", "alert(", "onerror=", "../", "..%2f",
            "%3cscript", "' or '1'='1", "\" or \"1\"=\"1", "'1--", "'--", "\"--", "/debug",
            ".env", "trace=true", "cmd=", "exec=", "sleep(", "benchmark(",
            "information_schema", ";cat ", "|id", "$(", "url=http://127.0.0.1",
            "url=http://localhost", "169.254.169.254", "/latest/meta-data",
            "metadata", "phpinfo", ".git/", "swagger",
            # Body-specific attack markers
            "<!entity", "<!doctype", "system(", "passthru(", "shell_exec(",
            "base64_decode(", "eval(", "assert(", "preg_replace(",
            "java.lang.runtime", "classloader", "ognl.", "freemarker",
            "__proto__", "constructor[prototype]", "prototype.pollution",
        ]
        return (
            any(marker in decoded for marker in attack_markers)
            or self._has_sql_injection_marker(decoded)
            or self._has_bypass_obfuscation_marker(decoded)
        )

    def _ml_label_supported_by_request(
        self,
        label: Optional[str],
        request_target: str,
        request_body: Optional[str] = None,
        allow_weak_signal: bool = False,
    ) -> bool:
        body = request_body or ""
        if label == "A03-Injection":
            return self._has_injection_marker(request_target) or self._has_injection_marker(body) or self._has_xxe_marker(body)
        if label == "A10-ServerSideRequestForgery":
            return self._has_ssrf_marker(request_target) or self._has_ssrf_marker(body)
        if label == "A05-SecurityMisconfiguration":
            return self._has_misconfiguration_marker(request_target) or self._has_misconfiguration_marker(body)
        if label == "A01-BrokenAccessControl":
            return self._has_access_control_marker(request_target) or self._has_access_control_marker(body) or self._has_mass_assignment_marker(body)
        if label == "A08-SoftwareDataIntegrityFailures":
            return self._has_deserialization_marker(body) or allow_weak_signal
        if label == "A09-SecurityLoggingMonitoringFailures":
            return allow_weak_signal and (
                self._has_bypass_obfuscation_marker(request_target)
                or self._has_bypass_obfuscation_marker(body)
            )
        return False

    def _has_injection_marker(self, request_target: str) -> bool:
        return (
            self._has_sql_injection_marker(request_target)
            or self._has_xss_marker(request_target)
            or self._has_command_injection_marker(request_target)
            or self._has_path_traversal_marker(request_target)
            or self._has_template_injection_marker(request_target)
        )

    def _has_sql_injection_marker(self, text: str) -> bool:
        decoded = self._normalized_detection_text(text)
        sql_patterns = [
            r"['\"]\s*\d+\s*--",
            r"['\"]\s*--",
            r"['\"]\s*(or|and)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+",
            r"(\bor\b|\band\b)\s+\d+\s*=\s*\d+",
            r"union\s+(all\s+)?select",
            r"union(?:/\*.*?\*/|\s|%0a|%09|%0d)+(all(?:/\*.*?\*/|\s|%0a|%09|%0d)+)?select",
            r"select(?:/\*.*?\*/|\s|%0a|%09|%0d)+.*from",
            r"(sleep|benchmark)\s*\(",
            r"information_schema",
        ]
        return any(re.search(pattern, decoded) for pattern in sql_patterns)

    def _has_xss_marker(self, request_target: str) -> bool:
        text = self._normalized_detection_text(request_target)
        return any(token in text for token in [
            "<script", "%3cscript", "alert(", "onerror=", "onload=", "javascript:",
            "document.cookie", "img src=", "svg/onload", "&#x3c;script", "&#60;script",
        ])

    def _has_command_injection_marker(self, request_target: str) -> bool:
        text = self._normalized_detection_text(request_target)
        return any(token in text for token in [
            "cmd=", "exec=", "command=", ";cat ", ";id", "|id", "|whoami", "$(",
            "`id`", "&&", "||", "%3b", "%26%26", "%7c",
        ])

    def _has_ssrf_marker(self, request_target: str) -> bool:
        text = self._normalized_detection_text(request_target)
        return any(token in text for token in [
            "url=http://127.0.0.1", "url=http://localhost", "url=https://127.0.0.1",
            "url=https://localhost", "169.254.169.254", "/latest/meta-data",
            "metadata.google", "metadata/compute", "file://", "gopher://",
        ])

    def _has_misconfiguration_marker(self, request_target: str) -> bool:
        text = self._normalized_detection_text(request_target)
        return any(token in text for token in [
            "/.env", "/.env.", "/debug", "trace=true", "config.php", "config.json", "web.config",
            "phpinfo", ".git/", ".svn/", ".hg/", ".ds_store", "swagger", "openapi.json",
            "server-status", "server-info", "actuator", "jolokia", "backup", ".bak",
            ".old", ".orig", ".save", ".zip", ".tar", ".tar.gz", ".sql", "docker-compose",
            "dockerfile", "kubeconfig", "jenkins", "grafana", "prometheus", "elasticsearch",
            "application.properties", "application.yml", "application.yaml", "id_rsa", "credentials",
        ])

    def _is_sensitive_misconfiguration_target(self, request_target: str) -> bool:
        text = self._normalized_detection_text(request_target)
        return any(token in text for token in [
            "/.env", ".git/", ".svn/", "config.php", "config.json", "web.config",
            "phpinfo", "server-status", "server-info", "docker-compose", "application.properties",
            "application.yml", "application.yaml", "id_rsa", ".sql", ".bak", ".old", ".orig",
        ])

    def _has_access_control_marker(self, request_target: str) -> bool:
        text = self._normalized_detection_text(request_target)
        if any(token in text for token in ["/login", "/signin", "/auth", "/logout", "/forgot"]):
            return False
        return any(token in text for token in [
            "role=admin", "isadmin=true", "user_id=1",
            "uid=1", "debug_user=", "impersonate=", "access_token=",
        ])

    # ------------------------------------------------------------------ #
    #  Body-specific detection methods                                     #
    # ------------------------------------------------------------------ #

    def _has_xxe_marker(self, body: str) -> bool:
        """Detect XML External Entity injection in request body."""
        text = self._normalized_detection_text(body)
        xxe_patterns = [
            r"<!entity\s+\w+\s+system",
            r"<!entity\s+\w+\s+public",
            r"<!doctype[^>]+\[",
            r"<!entity\s+%",
        ]
        return any(re.search(p, text) for p in xxe_patterns) or any(token in text for token in [
            "<!entity", "system(\"file://", "system('file://",
            "file:///etc/passwd", "file:///etc/shadow",
        ])

    def _has_deserialization_marker(self, body: str) -> bool:
        """Detect insecure deserialization payloads (Java, PHP, Python pickle)."""
        text = self._normalized_detection_text(body)
        # Java serialized object magic bytes (base64 encoded: rO0AB...)
        # PHP serialized objects, Python pickle opcodes
        markers = [
            "ro0ab",           # base64 of Java serialized magic bytes \xac\xed
            "o:8:",            # PHP serialized object
            "o:4:",
            "a:2:{",           # PHP serialized array with suspicious structure
            "java.lang.runtime",
            "java.lang.processbuilder",
            "classloader",
            "com.sun.org.apache.xalan",
            "ysoserial",
            "\x80\x02",        # Python pickle protocol 2 opcode
            "cposix\nsystem",  # Python pickle system call
        ]
        return any(m in text for m in markers)

    def _has_path_traversal_marker(self, body: str) -> bool:
        """Detect path traversal sequences in POST body parameters."""
        text = self._normalized_detection_text(body)
        return any(token in text for token in [
            "../", "..\\", "..%2f", "..%5c", "%2e%2e%2f", "%2e%2e/",
            "....//", "....\\\\", "/etc/passwd", "/etc/shadow",
            "c:\\windows\\", "c:/windows/",
        ])

    def _has_mass_assignment_marker(self, body: str) -> bool:
        """Detect mass assignment / parameter pollution attempts in POST body."""
        text = self._normalized_detection_text(body)
        # Common privilege-escalation field names injected via POST body
        suspicious_fields = [
            "isadmin", "is_admin", "admin=true", "role=admin", "role=superuser",
            "is_superuser", "is_staff=true", "privilege=", "permissions=",
            "user_type=admin", "account_type=admin", "verified=true",
            "email_verified=true", "bypass=", "override=",
        ]
        if any(f in text for f in suspicious_fields):
            return True
        # Prototype pollution
        return "__proto__" in body or "constructor[prototype]" in body.lower()

    def _has_template_injection_marker(self, body: str) -> bool:
        """Detect Server-Side Template Injection (SSTI) payloads."""
        text = self._normalized_detection_text(body)
        ssti_patterns = [
            r"\{\{.*\}\}",          # Jinja2 / Twig / Handlebars
            r"\$\{.*\}",            # FreeMarker / Thymeleaf
            r"#\{.*\}",             # Spring EL
            r"<%=.*%>",             # ERB / JSP
        ]
        return any(re.search(p, text) for p in ssti_patterns) or any(token in text for token in [
            "{{7*7}}", "${7*7}", "#{7*7}", "freemarker", "ognl.", "velocity",
        ])

    def _looks_like_normal_browser_request(self, parsed: ParsedAccessLog) -> bool:
        # POST/PUT/PATCH always need body inspection — never skip them as "normal"
        if parsed.method not in {"GET", "HEAD", "OPTIONS"} or parsed.status_code >= 400:
            return False
        target = unquote(parsed.request_target or "").lower()
        if "?" in target:
            return False
        return bool(re.search(r"(^/$|/[^/?#]+\.(html?|css|js|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|map)$)", target))

    def _is_low_signal_navigation(self, parsed: ParsedAccessLog) -> bool:
        # Never skip POST/PUT/PATCH — they carry a body that needs inspection
        if parsed.method not in {"GET", "HEAD", "OPTIONS"} or parsed.status_code >= 500:
            return False

        target = parsed.request_target or "/"
        decoded_target = unquote(target).lower()
        if self._has_attack_marker(target):
            return False
        if "?" in decoded_target or "=" in decoded_target:
            return False
        if any(char in decoded_target for char in ["'", "\"", "<", ">", ";", "|", "$", "\\"]):
            return False

        return bool(re.match(r"^/[a-z0-9._~!&()+,/:@%-]*$", decoded_target))

    def _is_clean_path(self, request_target: str) -> bool:
        decoded_target = unquote(request_target or "").lower()
        if "?" in decoded_target or "=" in decoded_target:
            return False
        if any(char in decoded_target for char in ["'", "\"", "<", ">", ";", "|", "$", "\\"]):
            return False
        return bool(re.match(r"^/[a-z0-9._~!&()+,/:@%-]*$", decoded_target))

    def _severity_from_log_event(
        self,
        parsed: ParsedAccessLog,
        ml: Optional[Dict],
        classifier: str = "rule",
        owasp: Optional[str] = None,
        attack_stage: str = "Suspicious Request",
    ) -> str:
        if parsed.status_code >= 500:
            return "critical"

        if attack_stage == "Likely Exploitation":
            return "critical"

        if attack_stage == "Suspicious Request":
            return "info" if owasp == "A05-SecurityMisconfiguration" else "warning"

        if classifier in {"rule", "hybrid"}:
            if owasp in {"A03-Injection", "A10-ServerSideRequestForgery", "A08-SoftwareDataIntegrityFailures"}:
                return "high"
            if owasp == "A05-SecurityMisconfiguration" and (
                parsed.status_code in {200, 204, 206, 301, 302, 401, 403}
                or self._is_sensitive_misconfiguration_target(parsed.request_target)
            ):
                return "high"
            if owasp in {"A01-BrokenAccessControl", "A05-SecurityMisconfiguration"}:
                return "warning"
            return "warning"

        confidence = ml.get("confidence", 0) if ml else 0
        if confidence >= 90:
            return "high"
        return "warning"

    def _deduplicate_findings(self, findings: List[Dict]) -> List[Dict]:
        seen = set()
        unique = []
        for finding in findings:
            key = (finding["owasp"], finding["title"], finding.get("location"))
            if key in seen:
                continue
            seen.add(key)
            unique.append(finding)
        return unique

    def _calculate_risk_score(self, findings: List[Dict]) -> int:
        if not findings:
            return 0

        severity_points = {"critical": 90, "high": 70, "warning": 40, "info": 18}
        scores = [severity_points.get(str(f.get("severity", "info")).lower(), 18) for f in findings]
        max_severity_score = max(scores)
        average_severity_score = sum(scores) / len(scores)
        total_occurrences = sum(max(1, int(f.get("occurrence_count", 1) or 1)) for f in findings)
        categories = {f.get("owasp") for f in findings if f.get("owasp")}
        attack_types = {f.get("attack_type") for f in findings if f.get("attack_type")}
        confidences = [float(f.get("confidence", 0) or 0) for f in findings]

        critical_count = sum(1 for f in findings if str(f.get("severity", "")).lower() == "critical")
        high_count = sum(1 for f in findings if str(f.get("severity", "")).lower() == "high")
        volume_bonus = min(12, math.log1p(total_occurrences) * 4.5)
        breadth_bonus = min(10, len(categories) * 2 + len(attack_types) * 0.8)
        confidence_bonus = min(5, (sum(confidences) / len(confidences)) / 20) if confidences else 0
        priority_bonus = min(15, critical_count * 4 + high_count * 2)

        score = (
            max_severity_score * 0.42
            + average_severity_score * 0.20
            + volume_bonus
            + breadth_bonus
            + confidence_bonus
            + priority_bonus
        )
        return max(1, min(100, int(round(score))))

    def _findings_by_severity(self, findings: List[Dict]) -> Dict[str, int]:
        counts = {"critical": 0, "high": 0, "warning": 0, "info": 0}
        for finding in findings:
            severity = finding["severity"].lower()
            counts[severity] = counts.get(severity, 0) + 1
        return counts

    def _summarize_correlated_sessions(self) -> List[Dict[str, object]]:
        summaries: List[Dict[str, object]] = []
        for source_ip, profile in self.ip_session_profiles.items():
            events = list(profile.get("events", []))
            if not events:
                continue
            endpoints = profile.get("endpoints", {}) or {}
            status_counts = profile.get("status_counts", {}) or {}
            total_requests = len(events)
            suspicious_requests = int(profile.get("suspicious_count", 0) or 0)
            if suspicious_requests == 0 and total_requests < 10:
                continue
            server_errors = sum(
                int(count)
                for code, count in dict(status_counts).items()
                if str(code).startswith("5")
            )
            summaries.append({
                "source_ip": source_ip,
                "total_requests": total_requests,
                "suspicious_requests": suspicious_requests,
                "endpoint_count": len(endpoints),
                "server_errors": server_errors,
                "top_endpoints": [
                    path for path, _count in sorted(
                        dict(endpoints).items(),
                        key=lambda item: int(item[1]),
                        reverse=True,
                    )[:5]
                ],
                "state": self.ip_state.get(source_ip, "NORMAL"),
            })
        return sorted(
            summaries,
            key=lambda item: (
                int(item.get("suspicious_requests", 0)),
                int(item.get("total_requests", 0)),
            ),
            reverse=True,
        )[:20]

    def _normalize_target(self, target_url: str) -> str:
        url = (target_url or "").strip()
        if not url:
            return url
        if not url.startswith(("http://", "https://")):
            url = f"http://{url}"
        parsed = urlparse(url)
        if not parsed.netloc:
            raise ValueError("Invalid target URL")
        return url

    def _remediation_for_owasp(self, owasp: str) -> str:
        mapping = {
            "A01-BrokenAccessControl": "Restrict privileged routes, require authentication, and validate authorization on every request.",
            "A02-CryptographicFailures": "Enforce HTTPS, HSTS, and modern TLS configuration across the target.",
            "A03-Injection": "Use parameterized queries, output encoding, and strict server-side validation for untrusted input.",
            "A05-SecurityMisconfiguration": "Harden the deployment, disable debug artifacts, and remove exposed internal files or endpoints.",
            "A06-VulnerableOutdatedComponents": "Patch or replace components that disclose versions or are past supported releases.",
            "A08-SoftwareDataIntegrityFailures": "Validate and sign serialized objects, restrict deserialization to trusted types, and use integrity checks for all data pipelines.",
            "A09-SecurityLoggingMonitoringFailures": "Improve monitoring, alerting, and failure visibility around rejected or malformed traffic.",
            "A10-ServerSideRequestForgery": "Block outbound requests to internal networks and validate destination allowlists on proxy-style features.",
        }
        return mapping.get(owasp, "Review the affected component and apply the relevant OWASP mitigation guidance.")


class LiveLogReceiver:
    def __init__(
        self,
        detection_engine: DetectionEngine,
        target_url: str,
        host: str = "0.0.0.0",
        port: int = 9999,
        log_output_path: Optional[str] = None,
    ):
        self.detection_engine = detection_engine
        self.target_url = target_url
        self.host = host
        self.port = port
        self.log_output_path = log_output_path or DetectionEngine.default_live_log_path(target_url)
        output_dir = os.path.dirname(self.log_output_path)
        if output_dir:
            os.makedirs(output_dir, exist_ok=True)

    def serve(
        self,
        should_stop=None,
        progress_callback: Optional[Callable[[str, str], None]] = None,
        event_callback: Optional[Callable[[Dict], None]] = None,
        traffic_callback: Optional[Callable[[Dict, Dict], None]] = None,
        line_callback: Optional[Callable[[str], None]] = None,
    ) -> Dict:
        target_url = self.detection_engine._normalize_target(self.target_url)
        self.detection_engine._ensure_model_loaded()
        metrics = {
            "mode": "live_log_stream",
            "target": target_url,
            "listen_host": self.host,
            "listen_port": self.port,
            "connection_count": 0,
            "log_lines_received": 0,
            "requests_parsed": 0,
            "ignored_internal_test_requests": 0,
            "suspicious_events": 0,
            "saved_log_path": self.log_output_path,
            "file_read_position": 0,
            "model_enabled": bool(DetectionEngine._model_ready),
            "model_source": DetectionEngine._model_source,
            "model_error": DetectionEngine._model_error,
            "normalized_logs": [],
            "normalized_logs_count": 0,
            "started_at": time.time(),
        }

        def progress(step: str, message: str) -> None:
            if progress_callback:
                progress_callback(step, message)

        with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as server:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind((self.host, self.port))
            server.listen(1)
            server.settimeout(1.0)
            progress("listening", f"Listening for VM log stream on {self.host}:{self.port} and saving to {self.log_output_path}")

            while not self._stop_requested(should_stop):
                try:
                    conn, addr = server.accept()
                except socket.timeout:
                    continue

                metrics["connection_count"] += 1
                progress("connected", f"Connected to VM sender at {addr[0]}:{addr[1]}")

                with closing(conn):
                    conn.settimeout(1.0)
                    buffer = ""
                    while not self._stop_requested(should_stop):
                        try:
                            payload = conn.recv(4096)
                        except socket.timeout:
                            continue

                        if not payload:
                            progress("disconnected", "VM sender disconnected")
                            break

                        buffer += payload.decode(errors="ignore")
                        while "\n" in buffer:
                            raw_line, buffer = buffer.split("\n", 1)
                            self._save_and_process_stream_line(
                                raw_line,
                                metrics,
                                event_callback,
                                traffic_callback,
                                line_callback,
                            )

                    if buffer.strip():
                        self._save_and_process_stream_line(
                            buffer.strip(),
                            metrics,
                            event_callback,
                            traffic_callback,
                            line_callback,
                        )
                        buffer = ""

        metrics["duration_seconds"] = round(time.time() - metrics["started_at"], 2)
        metrics["correlated_sessions"] = self.detection_engine._summarize_correlated_sessions()
        metrics.pop("started_at", None)
        if self._stop_requested(should_stop):
            progress("stopped", "Live detection listener stopped")
            metrics["status"] = "stopped"
        else:
            progress("complete", "Live detection listener finished")
            metrics["status"] = "completed"
        return metrics

    def _save_and_process_stream_line(
        self,
        raw_line: str,
        metrics: Dict,
        event_callback: Optional[Callable[[Dict], None]],
        traffic_callback: Optional[Callable[[Dict, Dict], None]],
        line_callback: Optional[Callable[[str], None]],
    ) -> None:
        if not raw_line.strip():
            return

        metrics["log_lines_received"] += 1
        output_dir = os.path.dirname(self.log_output_path)
        if output_dir:
            os.makedirs(output_dir, exist_ok=True)
        with open(self.log_output_path, "a", encoding="utf-8", errors="ignore") as handle:
            handle.write(raw_line.rstrip("\n") + "\n")

        if line_callback:
            line_callback(raw_line)

        analyzed = self.detection_engine.analyze_log_line(self.target_url, raw_line.rstrip("\n"))
        if analyzed:
            self._consume_processed_result(analyzed, metrics, event_callback, traffic_callback)

    def _consume_processed_result(
        self,
        result: Dict,
        metrics: Dict,
        event_callback: Optional[Callable[[Dict], None]],
        traffic_callback: Optional[Callable[[Dict, Dict], None]],
    ) -> None:
        if not result or not result.get("parsed"):
            return

        metrics["requests_parsed"] += 1
        parsed = result["parsed"]
        normalized_log = result.get("normalized")
        self.detection_engine._append_normalized_metric(metrics, normalized_log)
        metrics["last_request_target"] = parsed.request_target
        metrics["last_status_code"] = parsed.status_code
        metrics["last_source_ip"] = parsed.remote_host
        if normalized_log:
            metrics["last_normalized_pattern"] = normalized_log.get("normalized_pattern")

        if result.get("ignored"):
            metrics["ignored_internal_test_requests"] = metrics.get("ignored_internal_test_requests", 0) + 1
            if traffic_callback:
                traffic_callback(result, metrics)
            return

        if not result.get("finding"):
            if traffic_callback:
                traffic_callback(result, metrics)
            return

        metrics["suspicious_events"] += 1
        prediction = result.get("prediction") or {}
        metrics["last_detected_label"] = result["finding"]["owasp"]

        if traffic_callback:
            traffic_callback(result, metrics)
        if event_callback:
            event_callback(result)

    def _stop_requested(self, should_stop) -> bool:
        if should_stop is None:
            return False
        if callable(should_stop):
            return bool(should_stop())
        is_set = getattr(should_stop, "is_set", None)
        if callable(is_set):
            return bool(is_set())
        return bool(should_stop)


def calculate_entropy(value: str) -> float:
    if not value:
        return 0.0
    probabilities = [float(value.count(char)) / len(value) for char in dict.fromkeys(value)]
    return -sum(prob * math.log(prob) / math.log(2.0) for prob in probabilities)


class WebsiteScanner:
    def scan(self, domain: str) -> List[Dict]:
        findings = []
        url = domain if domain.startswith("http") else f"http://{domain}"
        try:
            response = requests.get(url, timeout=2.5, verify=False)
            headers = response.headers
            if not url.startswith("https"):
                findings.append({"cat": "A02", "msg": "No HTTPS"})
            if "Strict-Transport-Security" not in headers:
                findings.append({"cat": "A02", "msg": "Missing HSTS"})
            for header in ["X-Frame-Options", "Content-Security-Policy", "X-Content-Type-Options"]:
                if header not in headers:
                    findings.append({"cat": "A05", "msg": f"Missing {header}"})
            server = headers.get("Server", "")
            if re.search(r"\d", server):
                findings.append({"cat": "A06", "msg": f"Version Exposed: {server}"})
        except Exception as exc:
            findings.append({"cat": "A09", "msg": f"Connection Failed: {exc}"})
        return findings