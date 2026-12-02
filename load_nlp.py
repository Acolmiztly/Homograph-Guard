"""Local GGUF NLP loader with BeautifulSoup HTML extraction for context & keywords."""

from collections import Counter
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import ssl
import threading
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from bs4 import BeautifulSoup
from llama_cpp import Llama

# Default directory and GGUF model path for local inference.
DEFAULT_MODELS_DIR: Path = Path(__file__).resolve().parent / "model"
DEFAULT_GGUF_PATH: Path = DEFAULT_MODELS_DIR / "Qwen2.5-1.5B-Instruct-Q3_K_L.gguf"

_STRIP_TAGS: tuple[str, ...] = (
    # "script",
    # "style",
    # "noscript",
     "svg",
    # "template",
)

_STOPWORDS: frozenset[str] = frozenset(
    {
        "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
        "have", "has", "had", "not", "but", "you", "your", "all", "can", "will",
        "more", "about", "into", "over", "after", "than", "then", "them", "they",
        "she", "him", "his", "her", "its", "our", "out", "use", "used", "using",
        "per", "con", "che", "una", "uno", "gli", "del", "della", "delle", "degli",
        "nel", "nella", "nelle", "sul", "sulla", "sulle", "sono", "anche", "come",
        "piu", "più", "quale", "quali", "dove", "quando", "questo", "questa",
    }
)

_BLOCKED_HTTP_PREFIXES: tuple[str, ...] = (
    "http_401",
    "http_403",
    "http_404",
    "http_410",
    "http_429",
    "http_500",
    "http_502",
    "http_503",
    "http_504",
)

_DEFAULT_HTTP_HEADERS: dict[str, str] = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9,it;q=0.8",
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/126.0.0.0 Safari/537.36"
    ),
}


"""
Resolves and validates the filesystem path to the target GGUF model file.
Input:
- model_path (str | Path | None): Optional custom path to the GGUF model file (default: None, uses DEFAULT_GGUF_PATH).
Output:
- Path: Resolved path to the existing GGUF model file.
"""
def resolve_model_path(model_path: str | Path | None = None) -> Path:
    target = Path(model_path) if model_path is not None else DEFAULT_GGUF_PATH
    resolved = target.expanduser().resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"GGUF model file not found: '{resolved}'")
    return resolved


"""
Normalizes a domain or host string to lowercase without trailing dots or wildcard prefixes.
Input:
- host_or_url (str): Raw domain, host, or URL string to normalize.
Output:
- str: Cleaned lowercase domain string.
"""
def _clean_domain(host_or_url: str) -> str:
    cleaned = host_or_url.strip().lower().rstrip(".")
    if cleaned.startswith("*."):
        cleaned = cleaned[2:]
    return cleaned


"""
Checks whether an error string represents an HTTP access-denied, missing-resource, or server error status.
Input:
- err (str | None): Error or HTTP status identifier string to inspect.
Output:
- bool: True if the status matches a blocked or HTTP error prefix, False otherwise.
"""
def _is_blocked_or_error_status(err: str | None) -> bool:
    if not err:
        return False
    low = err.lower()
    return any(low.startswith(prefix) for prefix in _BLOCKED_HTTP_PREFIXES)


"""
Truncates text to at most max_chars characters while avoiding mid-word breaks when possible.
Input:
- text (str): Input text string to truncate.
- max_chars (int): Maximum allowed character length.
Output:
- str: Truncated and whitespace-trimmed text string.
"""
def _truncate_clean(text: str, max_chars: int) -> str:
    if max_chars <= 0 or len(text) <= max_chars:
        return text
    cut = text[:max_chars]
    last_space = cut.rfind(" ")
    if last_space >= int(max_chars * 0.8):
        cut = cut[:last_space]
    return cut.strip()


"""
Extracts clean, visible text from raw HTML using BeautifulSoup while stripping non-content tags.
Input:
- html (str): Raw HTML markup string to parse.
- parser (str): BeautifulSoup parser backend to use (default: 'html.parser').
- max_chars (int): Maximum character length of the extracted text (default: 4000).
Output:
- str: Normalized plain text extracted from the HTML document.
"""
def extract_html_text(
    html: str,
    *,
    parser: str = "html.parser",
    max_chars: int = 4000,
) -> str:
    if not html or not html.strip():
        return ""

    soup = BeautifulSoup(html, parser)
    for tag in soup.find_all(list(_STRIP_TAGS)):
        tag.decompose()

    normalized = " ".join(soup.get_text(separator=" ", strip=True).split())
    return _truncate_clean(normalized, max_chars)


"""
Removes optional surrounding Markdown code fences from a text response.
Input:
- raw_text (str): Raw string potentially wrapped in triple-backtick code fences.
Output:
- str: Unwrapped and trimmed text string.
"""
def _strip_code_fences(raw_text: str) -> str:
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if lines and lines[0].lstrip().startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        cleaned = "\n".join(lines).strip()
    return cleaned


"""
Parses a JSON object from model output, stripping code fences, surrounding prose, and trailing commas.
Input:
- raw_text (str): Raw text emitted by the language model.
Output:
- dict[str, Any]: Parsed JSON dictionary object.
"""
def _parse_json_object(raw_text: str) -> dict[str, Any]:
    cleaned = _strip_code_fences(raw_text)

    start = cleaned.find("{")
    end = cleaned.rfind("}")
    candidate = cleaned[start : end + 1] if (start != -1 and end > start) else cleaned

    # Fix common trailing commas before '}' or ']' emitted by small models.
    candidate = re.sub(r",\s*([}\]])", r"\1", candidate)

    parsed = json.loads(candidate)
    if not isinstance(parsed, dict):
        raise ValueError("Model output did not return a JSON object.")
    return parsed


"""
Normalizes a list or delimited string of keywords into deduplicated lowercase terms.
Input:
- raw_keywords (Any): Raw list or delimiter-separated string of candidate keywords.
- max_keywords (int): Maximum number of normalized keywords to return.
Output:
- list[str]: Deduplicated list of normalized keyword strings.
"""
def _normalize_keywords(raw_keywords: Any, max_keywords: int) -> list[str]:
    if max_keywords <= 0:
        return []

    items: list[Any]
    if isinstance(raw_keywords, list):
        items = raw_keywords
    elif isinstance(raw_keywords, str):
        items = re.split(r"[,;\n]+", raw_keywords)
    else:
        return []

    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if not isinstance(item, str):
            continue
        term = " ".join(item.strip().lower().strip("\"'").split())
        if not term or term in seen:
            continue
        seen.add(term)
        result.append(term)
        if len(result) >= max_keywords:
            break
    return result


"""
Extracts frequency-based fallback keywords from plain text when structured LLM extraction fails.
Input:
- text (str): Normalized source text to tokenize.
- max_keywords (int): Maximum number of top keywords to extract.
Output:
- list[str]: List of the most frequent non-stopword tokens.
"""
def _fallback_keywords_from_text(text: str, max_keywords: int) -> list[str]:
    if max_keywords <= 0 or not text.strip():
        return []
    tokens = re.findall(r"[a-zA-Z0-9_-]{3,}", text.lower())
    counts = Counter(
        tok for tok in tokens if tok not in _STOPWORDS and not tok.isdigit()
    )
    return [word for word, _ in counts.most_common(max_keywords)]


@dataclass
class NlpEngine:
    """Standardized interface for webpage context and keyword extraction."""

    llm: Llama
    model_path: Path
    n_ctx: int = 4096
    default_max_tokens: int = 384
    default_temperature: float = 0.1
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    """
    Normalizes whitespace and truncates input text so it fits safely within the model context window.
    Input:
    - text (str): Raw input text to bound.
    - max_input_chars (int): Upper character limit before applying context-window budgeting (default: 6000).
    Output:
    - str: Whitespace-normalized and length-bounded text string.
    """
    def _bound_input_text(self, text: str, max_input_chars: int = 6000) -> str:
        normalized = " ".join(text.strip().split())
        ctx_char_budget = max(800, int(self.n_ctx * 2.0))
        limit = min(max_input_chars, ctx_char_budget)
        return _truncate_clean(normalized, limit)

    """
    Sends a chat completion prompt to the loaded GGUF model in a thread-safe manner and returns the trimmed response.
    Input:
    - prompt (str): User prompt text sent to the model.
    - system_prompt (str): System instruction guiding model behavior (default: 'You analyze text and return accurate, concise results.').
    - max_tokens (int | None): Optional maximum generation token limit (default: None, uses default_max_tokens).
    - temperature (float | None): Optional sampling temperature (default: None, uses default_temperature).
    Output:
    - str: Trimmed assistant text response, or an empty string if unavailable.
    """
    def ask(
        self,
        prompt: str,
        *,
        system_prompt: str = "You analyze text and return accurate, concise results.",
        max_tokens: int | None = None,
        temperature: float | None = None,
    ) -> str:
        effective_max_tokens = (
            self.default_max_tokens if max_tokens is None else max_tokens
        )
        effective_temp = (
            self.default_temperature if temperature is None else temperature
        )

        with self._lock:
            if self.llm is None:
                return ""
            response = self.llm.create_chat_completion(
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": prompt},
                ],
                max_tokens=effective_max_tokens,
                temperature=effective_temp,
            )

        choices = response.get("choices") or []
        if not choices:
            return ""
        message = choices[0].get("message") or {}
        content = message.get("content")
        return (content or "").strip()

    """
    Requests a JSON object from the model, automatically retrying once with stricter formatting instructions if parsing fails.
    Input:
    - prompt (str): User prompt requesting JSON output.
    - system_prompt (str): System instruction enforcing JSON formatting.
    - max_tokens (int): Maximum generation token limit for each attempt.
    Output:
    - tuple[dict[str, Any], str]: Pair of (parsed JSON dictionary or empty dict on failure, raw model response text).
    """
    def _ask_json(
        self,
        prompt: str,
        *,
        system_prompt: str,
        max_tokens: int,
    ) -> tuple[dict[str, Any], str]:
        raw = self.ask(
            prompt,
            system_prompt=system_prompt,
            max_tokens=max_tokens,
            temperature=0.0,
        )
        try:
            return _parse_json_object(raw), raw
        except (ValueError, json.JSONDecodeError):
            retry_prompt = (
                "Your previous response was not valid JSON.\n"
                "Return ONLY a single valid JSON object with no markdown or extra text.\n\n"
                f"{prompt}"
            )
            retry_raw = self.ask(
                retry_prompt,
                system_prompt=system_prompt,
                max_tokens=max_tokens,
                temperature=0.0,
            )
            try:
                return _parse_json_object(retry_raw), retry_raw
            except (ValueError, json.JSONDecodeError):
                return {}, retry_raw

    """
    Identifies the primary topic, domain context, or purpose of a text or webpage as a concise phrase.
    Input:
    - text (str): Input text or extracted webpage content to classify.
    - max_tokens (int): Maximum generation token limit (default: 128).
    Output:
    - str: Short context phrase describing the text topic, or an empty string if input is empty.
    """
    def detect_context(
        self,
        text: str,
        *,
        max_tokens: int = 128,
    ) -> str:
        bounded = self._bound_input_text(text)
        if not bounded:
            return ""
        prompt = (
            "Identify the primary context, domain topic, or purpose of the text below "
            "in a short phrase (2-6 words). Return only the context phrase.\n\n"
            f"Text:\n{bounded}"
        )
        return self.ask(
            prompt,
            system_prompt="You identify concise text contexts accurately.",
            max_tokens=max_tokens,
            temperature=0.0,
        )

    """
    Extracts key terms and short phrases from text using the LLM with frequency-based fallback.
    Input:
    - text (str): Input text from which to extract keywords.
    - max_keywords (int): Maximum number of keywords to return (default: 10).
    - max_tokens (int): Maximum generation token limit (default: 256).
    Output:
    - list[str]: List of normalized extracted keywords.
    """
    def extract_keywords(
        self,
        text: str,
        *,
        max_keywords: int = 10,
        max_tokens: int = 256,
    ) -> list[str]:
        bounded = self._bound_input_text(text)
        if not bounded or max_keywords <= 0:
            return []

        prompt = (
            f"Extract up to {max_keywords} key words or short key phrases from the text below.\n"
            'Return ONLY a JSON object with this exact shape: {"keywords": ["..."]}\n\n'
            f"Text:\n{bounded}"
        )
        parsed, raw = self._ask_json(
            prompt,
            system_prompt="You extract keywords and output strictly valid JSON.",
            max_tokens=max_tokens,
        )
        keywords = _normalize_keywords(parsed.get("keywords"), max_keywords=max_keywords)
        if keywords:
            return keywords
        normalized_raw = _normalize_keywords(raw, max_keywords=max_keywords)
        if normalized_raw:
            return normalized_raw
        return _fallback_keywords_from_text(bounded, max_keywords=max_keywords)

    """
    Extracts both the primary context phrase and relevant keywords from plain text in a single inference call.
    Input:
    - text (str): Plain text content to analyze.
    - max_keywords (int): Maximum number of keywords to extract (default: 10).
    - max_tokens (int): Maximum generation token limit (default: 384).
    Output:
    - dict[str, Any]: Dictionary containing 'context' (str) and 'keywords' (list[str]).
    """
    def analyze_text(
        self,
        text: str,
        *,
        max_keywords: int = 10,
        max_tokens: int = 384,
    ) -> dict[str, Any]:
        bounded = self._bound_input_text(text)
        if not bounded:
            return {"context": "", "keywords": []}

        prompt = (
            "Analyze the text below and identify:\n"
            "1. 'context': the main topic or purpose of the page/text (short phrase).\n"
            f"2. 'keywords': up to {max_keywords} relevant keywords/key phrases.\n"
            'Return ONLY valid JSON with this shape: {"context": "...", "keywords": ["..."]}\n\n'
            f"Text:\n{bounded}"
        )
        parsed, _ = self._ask_json(
            prompt,
            system_prompt="You analyze text and output strictly valid JSON objects.",
            max_tokens=max_tokens,
        )
        context = str(parsed.get("context", "")).strip()
        keywords = _normalize_keywords(parsed.get("keywords"), max_keywords=max_keywords)
        if not keywords and bounded:
            keywords = _fallback_keywords_from_text(bounded, max_keywords=max_keywords)
        return {
            "context": context,
            "keywords": keywords,
        }

    """
    Extracts readable text from HTML via BeautifulSoup and analyzes it to return context, keywords, and extracted text length.
    Input:
    - html (str): Raw HTML markup string to analyze.
    - max_chars (int): Maximum character length of extracted HTML text (default: 4000).
    - max_keywords (int): Maximum number of keywords to extract (default: 10).
    Output:
    - dict[str, Any]: Dictionary containing 'context', 'keywords', and 'text_length'.
    """
    def analyze_html(
        self,
        html: str,
        *,
        max_chars: int = 4000,
        max_keywords: int = 10,
    ) -> dict[str, Any]:
        clean_text = extract_html_text(html, max_chars=max_chars)
        result = self.analyze_text(clean_text, max_keywords=max_keywords)
        result["text_length"] = len(clean_text)
        return result

    """
    Releases underlying llama.cpp model resources cleanly in a thread-safe manner.
    """
    def close(self) -> None:
        with self._lock:
            llm = self.llm
            self.llm = None  # type: ignore[assignment]
            if llm is not None and hasattr(llm, "close"):
                try:
                    llm.close()
                except Exception:  # noqa: BLE001
                    pass


"""
Loads the GGUF model with llama.cpp and returns a configured NlpEngine instance.
Input:
- model_path (str | Path | None): Optional path to the GGUF model file (default: None, uses DEFAULT_GGUF_PATH).
- n_ctx (int): Context window size in tokens (default: 4096).
- n_batch (int | None): Optional prompt evaluation batch size (default: None).
- n_threads (int | None): Optional number of CPU threads to use (default: None).
- n_gpu_layers (int): Number of model layers to offload to GPU (default: 0).
- chat_format (str | None): Optional llama.cpp chat template format name (default: None).
- verbose (bool): Whether to enable verbose llama.cpp logging (default: False).
Output:
- NlpEngine: Initialized NLP inference engine wrapping the loaded model.
"""
def load_model(
    model_path: str | Path | None = None,
    *,
    n_ctx: int = 4096,
    n_batch: int | None = None,
    n_threads: int | None = None,
    n_gpu_layers: int = 0,
    chat_format: str | None = None,
    verbose: bool = False,
) -> NlpEngine:
    resolved_path = resolve_model_path(model_path)
    kwargs: dict[str, Any] = {
        "model_path": str(resolved_path),
        "n_ctx": n_ctx,
        "n_gpu_layers": n_gpu_layers,
        "verbose": verbose,
    }
    if n_batch is not None:
        kwargs["n_batch"] = n_batch
    if n_threads is not None:
        kwargs["n_threads"] = n_threads
    if chat_format is not None:
        kwargs["chat_format"] = chat_format

    llm = Llama(**kwargs)
    return NlpEngine(llm=llm, model_path=resolved_path, n_ctx=n_ctx)


"""
Builds an ordered, deduplicated list of candidate HTTP/HTTPS URLs for fetching a root domain.
Input:
- root_domain (str): Root domain name to construct URLs for.
- preferred_url (str | None): Optional preferred URL to prioritize first (default: None).
Output:
- list[str]: Ordered list of candidate URLs to probe.
"""
def _build_root_urls(root_domain: str, preferred_url: str | None = None) -> list[str]:
    urls: list[str] = []

    """
    Normalizes a raw host or URL string and appends its HTTP/HTTPS candidate URLs if not already present.
    Input:
    - raw (str | None): Raw domain or URL string to add.
    """
    def _add(raw: str | None) -> None:
        if not raw:
            return
        val = raw.strip()
        if not val:
            return
        if "://" not in val:
            host = _clean_domain(val)
            if not host:
                return
            for scheme in ("https", "http"):
                candidate = f"{scheme}://{host}/"
                if candidate not in urls:
                    urls.append(candidate)
            return
        if val not in urls:
            urls.append(val)

    _add(preferred_url)
    _add(root_domain)

    clean_host = _clean_domain(root_domain)
    if clean_host and not clean_host.startswith("www."):
        _add(f"https://www.{clean_host}/")
        _add(f"http://www.{clean_host}/")
    return urls


"""
Fetches the HTML content of a root domain across candidate URLs and returns the body, source URL, and any error reason.
Input:
- root_domain (str): Root domain name to fetch.
- preferred_url (str | None): Optional preferred URL to try first (default: None).
- timeout (float): Per-request network timeout in seconds (default: 6.0).
- verify_tls (bool): Whether to enforce TLS certificate verification (default: False).
- max_bytes (int): Maximum response payload size in bytes to read (default: 1_500_000).
Output:
- tuple[str, str | None, str | None]: Tuple of (decoded HTML string, resolved source URL or None, error reason or None).
"""
def _fetch_root_html(
    root_domain: str,
    *,
    preferred_url: str | None = None,
    timeout: float = 6.0,
    verify_tls: bool = False,
    max_bytes: int = 1_500_000,
) -> tuple[str, str | None, str | None]:
    urls = _build_root_urls(root_domain, preferred_url=preferred_url)
    if not urls:
        return "", None, "empty_root_domain"

    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    last_err: str | None = None
    for url in urls:
        req = Request(url, headers=_DEFAULT_HTTP_HEADERS, method="GET")
        try:
            with urlopen(req, timeout=timeout, context=ctx) as resp:
                raw = resp.read(max_bytes + 1)
                if len(raw) > max_bytes:
                    raw = raw[:max_bytes]
                charset = resp.headers.get_content_charset() if resp.headers else None
                html = raw.decode(charset or "utf-8", errors="replace")
                if html.strip():
                    return html, url, None
                last_err = "empty_response_body"
        except HTTPError as exc:
            last_err = f"http_{exc.code}"
        except (URLError, TimeoutError, OSError, ValueError) as exc:
            last_err = f"{type(exc).__name__}:{exc}"

    return "", None, last_err or "root_fetch_failed"


"""
Extracts reference context and keywords for a root domain from provided text, HTML, or a live HTTP fetch.
Input:
- root_domain (str): Root domain name to analyze.
- engine (NlpEngine | None): Optional loaded NLP engine for LLM-based extraction (default: None, uses keyword fallback).
- root_html (str | None): Optional pre-fetched HTML content for the root domain (default: None).
- root_text (str | None): Optional pre-extracted plain text for the root domain (default: None).
- preferred_url (str | None): Optional preferred URL when fetching HTML online (default: None).
- online (bool): Whether to fetch the root domain over HTTP/HTTPS when no text or HTML is supplied (default: True).
- timeout (float): Network timeout in seconds for online HTML fetching (default: 6.0).
- verify_tls (bool): Whether to enforce TLS certificate verification during online fetch (default: False).
- max_chars (int): Maximum character length of text analyzed (default: 4000).
- max_keywords (int): Maximum number of reference keywords to extract (default: 10).
Output:
- dict[str, Any]: Dictionary containing root_domain, context, keywords, source_kind, source_url, extracted_chars, and fetch_error.
"""
def extract_root_reference(
    root_domain: str,
    *,
    engine: NlpEngine | None = None,
    root_html: str | None = None,
    root_text: str | None = None,
    preferred_url: str | None = None,
    online: bool = True,
    timeout: float = 6.0,
    verify_tls: bool = False,
    max_chars: int = 4000,
    max_keywords: int = 10,
) -> dict[str, Any]:
    clean_domain = _clean_domain(root_domain)
    source_url = preferred_url
    fetch_error: str | None = None

    text_to_analyze = ""
    source_kind = "none"

    if root_text and root_text.strip():
        text_to_analyze = _truncate_clean(" ".join(root_text.split()), max_chars)
        source_kind = "text"
    elif root_html and root_html.strip():
        text_to_analyze = extract_html_text(root_html, max_chars=max_chars)
        source_kind = "html"
    elif online:
        fetched_html, fetched_url, fetch_error = _fetch_root_html(
            clean_domain,
            preferred_url=preferred_url,
            timeout=timeout,
            verify_tls=verify_tls,
        )
        source_url = fetched_url or preferred_url
        if fetched_html.strip() and not _is_blocked_or_error_status(fetch_error):
            text_to_analyze = extract_html_text(fetched_html, max_chars=max_chars)
            source_kind = "fetched_html"
        elif _is_blocked_or_error_status(fetch_error):
            source_kind = "http_error"

    if not text_to_analyze.strip():
        return {
            "root_domain": clean_domain,
            "context": "",
            "keywords": [],
            "source_kind": source_kind,
            "source_url": source_url,
            "extracted_chars": 0,
            "fetch_error": fetch_error,
        }

    if engine is not None:
        analysis = engine.analyze_text(text_to_analyze, max_keywords=max_keywords)
        ctx = str(analysis.get("context") or "").strip()
        kws = _normalize_keywords(analysis.get("keywords"), max_keywords=max_keywords)
    else:
        ctx = ""
        kws = _fallback_keywords_from_text(text_to_analyze, max_keywords=max_keywords)

    return {
        "root_domain": clean_domain,
        "context": ctx,
        "keywords": kws,
        "source_kind": source_kind,
        "source_url": source_url,
        "extracted_chars": len(text_to_analyze),
        "fetch_error": fetch_error,
    }