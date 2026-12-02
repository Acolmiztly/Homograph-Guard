"""Visual page similarity check using Pillow and Selenium with screenshots stored in Screen."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
import hashlib
import math
import os
from pathlib import Path
import re
import threading
import time
from typing import Any

from PIL import Image, ImageChops, ImageDraw, ImageFont, ImageStat

from init_archive import update_run
from score_calculator import CheckResult

CONTROL_NAME = "pillow_check"
DEFAULT_WEIGHT_BASE = 1.25
DEFAULT_CRIT_THRESHOLD = 0.85

DEFAULT_SCREEN_DIR: Path = Path(__file__).resolve().parent.parent / "Screen"
DEFAULT_COMPARE_SIZE: tuple[int, int] = (640, 360)

ScreenshotFetcher = Callable[[str, Path], Path | str | None]

_CACHE_LOCK = threading.Lock()
_SCREENSHOT_CACHE: dict[tuple[str, str], Path] = {}
_FETCHER_LOCK = threading.Lock()
_SHARED_SELENIUM_FETCHER: Any = None
_HOST_LOCKS_GUARD = threading.Lock()
_HOST_LOCKS: dict[tuple[str, str], threading.Lock] = {}


"""
Returns a per-host lock to prevent concurrent screenshot captures of the same target.
Input:
- cache_key (tuple[str, str]): Cache key identifying the scope namespace and normalized target host.
Output:
- threading.Lock: Dedicated threading.Lock instance for the given host key.
"""
def _get_host_lock(cache_key: tuple[str, str]) -> threading.Lock:
    with _HOST_LOCKS_GUARD:
        lock = _HOST_LOCKS.get(cache_key)
        if lock is None:
            lock = threading.Lock()
            _HOST_LOCKS[cache_key] = lock
        return lock


"""
Clamps a finite numeric value into the closed interval [0.0, 1.0].
Input:
- value (float): Numeric value to clamp.
Output:
- float: Clamped finite value within [0.0, 1.0], or 0.0 if non-finite.
"""
def _clamp01(value: float) -> float:
    if not math.isfinite(value):
        return 0.0
    return max(0.0, min(1.0, float(value)))


"""
Normalizes a domain or subdomain name to lowercase without wildcard prefixes or trailing dots.
Input:
- host (str): Raw domain or subdomain string to normalize.
Output:
- str: Cleaned and normalized domain or subdomain string.
"""
def _clean_host(host: str) -> str:
    cleaned = host.strip().lower().rstrip(".")
    if cleaned.startswith("*."):
        cleaned = cleaned[2:]
    return cleaned


"""
Returns a filesystem-safe directory name for a root domain.
Input:
- domain (str): Root domain string to sanitize for filesystem usage.
Output:
- str: Filesystem-safe folder name, or an empty string if input is empty.
"""
def _safe_domain_dirname(domain: str) -> str:
    clean = _clean_host(domain)
    if not clean:
        return ""
    return re.sub(r"[^a-z0-9._-]+", "_", clean).strip("._-") or "root"


"""
Resolves the root-scoped screenshot directory '<screen_dir>/<root_domain>' when root_domain is provided.
Input:
- screen_dir (str | Path): Base directory path for storing screenshots.
- root_domain (str): Optional root domain used to scope the subdirectory (default: "").
Output:
- Path: Resolved screenshot directory path scoped by root domain when provided.
"""
def _resolve_root_screen_dir(
    screen_dir: str | Path,
    root_domain: str = "",
) -> Path:
    base_path = Path(screen_dir)
    root_folder = _safe_domain_dirname(root_domain)
    if not root_folder:
        return base_path
    if base_path.name.lower() == root_folder.lower():
        return base_path
    return base_path / root_folder


"""
Builds a cache namespace key scoped by root domain and output directory.
Input:
- out_dir (Path): Resolved screenshot output directory path.
- root_host (str): Normalized root domain hostname.
Output:
- str: Cache namespace key combining root host and output directory.
"""
def _cache_scope_key(out_dir: Path, root_host: str) -> str:
    resolved_dir = str(out_dir.resolve()) if out_dir.exists() else str(out_dir)
    return f"{root_host or 'default'}::{resolved_dir.lower()}"


"""
Creates a filesystem-safe filename stem with a short SHA-256 suffix for storing a domain screenshot.
Input:
- host (str): Domain or hostname to derive a filename stem from.
Output:
- str: Sanitized filename stem suffixed with an 8-character hex digest.
"""
def _safe_filename_stem(host: str) -> str:
    clean = _clean_host(host) or "unknown"
    safe = re.sub(r"[^a-z0-9._-]+", "_", clean).strip("._") or "host"
    digest = hashlib.sha256(clean.encode("utf-8")).hexdigest()[:8]
    return f"{safe}_{digest}"


"""
Resolves the target screenshot file path inside screen_dir for a given host.
Input:
- host (str): Target domain or hostname.
- screen_dir (str | Path): Directory where screenshots are stored (default: DEFAULT_SCREEN_DIR).
- ext (str): Image file extension without or with leading dot (default: "png").
Output:
- Path: Full target screenshot file path inside screen_dir.
"""
def get_screenshot_path(
    host: str,
    screen_dir: str | Path = DEFAULT_SCREEN_DIR,
    *,
    ext: str = "png",
) -> Path:
    clean_ext = ext.strip().lower().lstrip(".") or "png"
    stem = _safe_filename_stem(host)
    return Path(screen_dir) / f"{stem}.{clean_ext}"


"""
Verifies that an image file exists, is non-empty, and can be decoded by Pillow with valid dimensions.
Input:
- path (str | Path | None): Path to the screenshot image file to validate.
Output:
- bool: True if the file exists, is non-empty, and opens as an image larger than 10x10 pixels, False otherwise.
"""
def _is_valid_screenshot(path: str | Path | None) -> bool:
    if path is None:
        return False
    p = Path(path)
    if not p.is_file() or p.stat().st_size == 0:
        return False
    try:
        with Image.open(p) as im:
            im.verify()
        with Image.open(p) as im:
            width, height = im.size
            return width > 10 and height > 10
    except Exception:  # noqa: BLE001
        return False


"""
Lazily creates and returns a shared thread-safe Selenium screenshot fetcher if Selenium is available.
Input:
- window_size (tuple[int, int]): Browser viewport dimensions as (width, height) in pixels (default: (1280, 720)).
- page_load_timeout (float): Maximum page load timeout in seconds for the WebDriver (default: 12.0).
Output:
- tuple[ScreenshotFetcher | None, str | None]: Tuple containing (shared Selenium fetcher or None, error string or None).
"""
def _get_default_selenium_fetcher(
    *,
    window_size: tuple[int, int] = (1280, 720),
    page_load_timeout: float = 12.0,
) -> tuple[ScreenshotFetcher | None, str | None]:
    global _SHARED_SELENIUM_FETCHER
    try:
        from selenium import webdriver  # noqa: F401
        from selenium.webdriver.chrome.options import Options  # noqa: F401
    except ImportError as exc:
        return None, f"selenium_unavailable:{exc}"

    with _FETCHER_LOCK:
        if _SHARED_SELENIUM_FETCHER is None:
            _SHARED_SELENIUM_FETCHER = _ThreadSafeSeleniumFetcher(
                window_size=window_size,
                page_load_timeout=page_load_timeout,
            )
        return _SHARED_SELENIUM_FETCHER, None


class _ThreadSafeSeleniumFetcher:
    """Thread-local headless Chrome screenshot fetcher."""

    """
    Initializes configuration and thread-local storage for headless Chrome screenshot capture.
    Input:
    - window_size (tuple[int, int]): Browser viewport width and height in pixels (default: (1280, 720)).
    - page_load_timeout (float): Maximum page load timeout in seconds (default: 12.0).
    - script_timeout (float): Maximum asynchronous script timeout in seconds (default: 8.0).
    - accept_insecure_certs (bool): Whether to ignore TLS certificate validation errors (default: True).
    - headless (bool): Whether to run Chrome in headless mode (default: True).
    - user_agent (str): Custom User-Agent header string sent by the browser.
    """
    def __init__(
        self,
        *,
        window_size: tuple[int, int] = (1280, 720),
        page_load_timeout: float = 12.0,
        script_timeout: float = 8.0,
        accept_insecure_certs: bool = True,
        headless: bool = True,
        user_agent: str = (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
        ),
    ) -> None:
        self.window_size = window_size
        self.page_load_timeout = float(page_load_timeout)
        self.script_timeout = float(script_timeout)
        self.accept_insecure_certs = bool(accept_insecure_certs)
        self.headless = bool(headless)
        self.user_agent = user_agent
        self._local = threading.local()
        self._lock = threading.Lock()
        self._drivers: list[Any] = []

    """
    Returns the last capture error message recorded on the current worker thread.
    Output:
    - str | None: Last error note recorded on the thread, or None if no error occurred.
    """
    @property
    def last_error(self) -> str | None:
        return getattr(self._local, "last_error", None)

    """
    Builds an ordered list of candidate HTTP and HTTPS URLs to navigate to for a host.
    Input:
    - host (str): Target hostname or URL string.
    Output:
    - list[str]: Ordered list of candidate URLs to attempt loading.
    """
    def _build_urls(self, host: str) -> list[str]:
        clean = _clean_host(host)
        if not clean:
            return []
        if clean.startswith(("http://", "https://")):
            return [clean]
        urls = [f"https://{clean}", f"http://{clean}"]
        if not clean.startswith("www."):
            urls.append(f"https://www.{clean}")
        return urls

    """
    Instantiates and configures a new headless Chrome WebDriver instance and registers it for cleanup.
    Output:
    - Any: Configured Selenium Chrome WebDriver instance.
    """
    def _create_driver(self) -> Any:
        from selenium import webdriver
        from selenium.webdriver.chrome.options import Options

        opts = Options()
        opts.page_load_strategy = "eager"
        if self.headless:
            opts.add_argument("--headless=new")
        opts.add_argument("--no-sandbox")
        opts.add_argument("--disable-dev-shm-usage")
        opts.add_argument("--disable-gpu")
        opts.add_argument("--disable-extensions")
        opts.add_argument("--disable-notifications")
        opts.add_argument("--ignore-certificate-errors")
        opts.add_argument(f"--window-size={self.window_size[0]},{self.window_size[1]}")
        opts.add_argument(f"--user-agent={self.user_agent}")
        opts.accept_insecure_certs = self.accept_insecure_certs
        opts.add_experimental_option("excludeSwitches", ["enable-logging"])

        driver = webdriver.Chrome(options=opts)
        driver.set_page_load_timeout(self.page_load_timeout)
        driver.set_script_timeout(self.script_timeout)
        with self._lock:
            self._drivers.append(driver)
        return driver

    """
    Retrieves or lazily initializes the Chrome WebDriver instance bound to the current thread.
    Output:
    - Any: Thread-local Selenium Chrome WebDriver instance.
    """
    def _get_driver(self) -> Any:
        driver = getattr(self._local, "driver", None)
        if driver is None:
            driver = self._create_driver()
            self._local.driver = driver
        return driver

    """
    Quits and clears the current thread's Chrome WebDriver instance so a fresh driver can be initialized on retry.
    """
    def _reset_driver(self) -> None:
        driver = getattr(self._local, "driver", None)
        self._local.driver = None
        if driver is not None:
            with self._lock:
                if driver in self._drivers:
                    self._drivers.remove(driver)
            try:
                driver.quit()
            except Exception:  # noqa: BLE001
                pass

    """
    Captures an optimized PNG screenshot for a target host and saves it atomically to out_path.
    Input:
    - host (str): Target domain or URL to render and capture.
    - out_path (Path): Destination file path where the PNG screenshot should be saved.
    Output:
    - Path | None: Path to the saved valid screenshot file on success, or None if capture fails.
    """
    def __call__(self, host: str, out_path: Path) -> Path | None:
        from selenium.common.exceptions import TimeoutException, WebDriverException

        self._local.last_error = None
        urls = self._build_urls(host)
        if not urls:
            self._local.last_error = "empty_urls"
            return None

        target = Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        tid = threading.get_ident()
        tmp_raw = target.with_name(f"{target.stem}.{tid}.raw.png")
        tmp_opt = target.with_name(f"{target.stem}.{tid}.opt.png")

        def _save_atomic(drv: Any) -> Path | None:
            tmp_raw.unlink(missing_ok=True)
            tmp_opt.unlink(missing_ok=True)
            if drv.save_screenshot(str(tmp_raw)) and _is_valid_screenshot(tmp_raw):
                with Image.open(tmp_raw) as im:
                    im.convert("RGB").save(tmp_opt, format="PNG", optimize=True)
                if _is_valid_screenshot(tmp_opt):
                    os.replace(tmp_opt, target)
                    return target
            return None

        for attempt in range(2):
            try:
                driver = self._get_driver()
                for url in urls:
                    try:
                        driver.get(url)
                        time.sleep(0.8)
                        saved = _save_atomic(driver)
                        if saved is not None:
                            return saved
                    except TimeoutException as exc:
                        self._local.last_error = f"timeout:{url}:{exc}"
                        try:
                            saved = _save_atomic(driver)
                            if saved is not None:
                                return saved
                        except Exception as save_exc:  # noqa: BLE001
                            self._local.last_error = (
                                f"timeout_save_failed:{url}:{save_exc}"
                            )
                    except WebDriverException as exc:
                        self._local.last_error = (
                            f"webdriver:{url}:{type(exc).__name__}:{exc}"
                        )
                        continue
                break
            except Exception as exc:  # noqa: BLE001
                self._local.last_error = f"driver_init:{type(exc).__name__}:{exc}"
                self._reset_driver()
                if attempt == 1:
                    break
            finally:
                tmp_raw.unlink(missing_ok=True)
                tmp_opt.unlink(missing_ok=True)

        return None

    """
    Closes all active Selenium WebDriver instances managed by this fetcher.
    """
    def close(self) -> None:
        self._local.driver = None
        with self._lock:
            drivers = list(self._drivers)
            self._drivers.clear()
        for drv in drivers:
            try:
                drv.quit()
            except Exception:  # noqa: BLE001
                pass


"""
Closes any lazily instantiated shared Selenium WebDriver fetcher instances.
"""
def close_selenium_fetchers() -> None:
    global _SHARED_SELENIUM_FETCHER
    with _FETCHER_LOCK:
        fetcher = _SHARED_SELENIUM_FETCHER
        _SHARED_SELENIUM_FETCHER = None
    if fetcher is not None:
        fetcher.close()


"""
Renders a deterministic placeholder screenshot image using Pillow when no live browser capture exists.
Input:
- host (str): Target hostname displayed in the preview header.
- out_path (str | Path): Destination file path where the rendered image will be saved.
- title (str | None): Optional page title rendered in the fallback image body (default: None).
- snippet (str | None): Optional text snippet rendered in the fallback image body (default: None).
- size (tuple[int, int]): Output image dimensions as (width, height) in pixels (default: (1280, 720)).
Output:
- Path: Path to the saved fallback PNG screenshot.
"""
def render_fallback_screenshot(
    host: str,
    out_path: str | Path,
    *,
    title: str | None = None,
    snippet: str | None = None,
    size: tuple[int, int] = (1280, 720),
) -> Path:
    target_path = Path(out_path)
    target_path.parent.mkdir(parents=True, exist_ok=True)

    clean = _clean_host(host) or "unknown"
    bg_color = (245, 247, 250)
    header_color = (30, 41, 59)
    accent_color = (37, 99, 235)
    text_color = (15, 23, 42)

    img = Image.new("RGB", size, color=bg_color)
    draw = ImageDraw.Draw(img)
    font = ImageFont.load_default()

    draw.rectangle([0, 0, size[0], 56], fill=header_color)
    draw.rectangle([0, 56, size[0], 60], fill=accent_color)
    draw.text((24, 20), f"Preview: {clean}", fill=(255, 255, 255), font=font)

    y_cursor = 92
    if title:
        draw.text((24, y_cursor), f"Title: {title[:100]}", fill=text_color, font=font)
        y_cursor += 32

    body_text = (snippet or f"Captured view for {clean}").strip()
    wrapped_lines: list[str] = []
    line_width_chars = 96
    for idx in range(0, min(len(body_text), 800), line_width_chars):
        wrapped_lines.append(body_text[idx : idx + line_width_chars])

    for line in wrapped_lines:
        if y_cursor > size[1] - 28:
            break
        draw.text((24, y_cursor), line, fill=text_color, font=font)
        y_cursor += 24

    img.save(target_path)
    return target_path


"""
Computes normalized visual similarity in [0.0, 1.0] between two screenshot images using Pillow.
Input:
- reference_image_path (str | Path): File path to the reference domain screenshot.
- candidate_image_path (str | Path): File path to the candidate domain screenshot.
- compare_size (tuple[int, int]): Resolution (width, height) used to normalize both images prior to diffing (default: DEFAULT_COMPARE_SIZE).
Output:
- float: Normalized visual similarity score in [0.0, 1.0] rounded to 4 decimal places.
"""
def compute_visual_similarity(
    reference_image_path: str | Path,
    candidate_image_path: str | Path,
    *,
    compare_size: tuple[int, int] = DEFAULT_COMPARE_SIZE,
) -> float:
    ref_path = Path(reference_image_path)
    cand_path = Path(candidate_image_path)
    if not ref_path.is_file() or not cand_path.is_file():
        raise FileNotFoundError("One or both screenshot files do not exist.")

    with Image.open(ref_path) as ref_raw, Image.open(cand_path) as cand_raw:
        ref_norm = ref_raw.convert("L").resize(compare_size, Image.Resampling.BILINEAR)
        cand_norm = cand_raw.convert("L").resize(compare_size, Image.Resampling.BILINEAR)

        diff_img = ImageChops.difference(ref_norm, cand_norm)
        stat = ImageStat.Stat(diff_img)
        mean_diff = float(stat.mean[0]) if stat.mean else 255.0

    normalized_diff = _clamp01(mean_diff / 255.0)
    return round(_clamp01(1.0 - normalized_diff), 4)


"""
Obtains or captures a valid screenshot path for a host using caches, live Selenium, or fallback rendering.
Input:
- host (str): Target hostname to locate or capture a screenshot for.
- online (bool): Whether live Selenium browser capture is permitted.
- screen_dir (Path): Directory where screenshots are read from and stored.
- scope_key (str): Cache namespace key isolating screenshots per root domain and directory (default: "default").
- explicit_path (str | Path | None): Optional pre-existing screenshot file path to prioritize (default: None).
- fetcher (ScreenshotFetcher | None): Optional custom screenshot capture callable (default: None).
- allow_fallback_render (bool): Whether to generate a synthetic Pillow placeholder image if capture fails (default: False).
- fallback_title (str | None): Optional page title passed to the fallback renderer (default: None).
- fallback_snippet (str | None): Optional text snippet passed to the fallback renderer (default: None).
- use_cache (bool): Whether to reuse cached or existing on-disk screenshots (default: True).
Output:
- tuple[Path | None, str, str | None]: Tuple containing (resolved screenshot Path or None, source label string, optional capture error note).
"""
def _resolve_or_capture_screenshot(
    host: str,
    *,
    online: bool,
    screen_dir: Path,
    scope_key: str = "default",
    explicit_path: str | Path | None = None,
    fetcher: ScreenshotFetcher | None = None,
    allow_fallback_render: bool = False,
    fallback_title: str | None = None,
    fallback_snippet: str | None = None,
    use_cache: bool = True,
) -> tuple[Path | None, str, str | None]:
    clean = _clean_host(host)
    if not clean:
        return None, "invalid_host", None

    cache_key = (scope_key, clean)

    if explicit_path is not None and _is_valid_screenshot(explicit_path):
        exp = Path(explicit_path)
        if use_cache:
            with _CACHE_LOCK:
                _SCREENSHOT_CACHE[cache_key] = exp
        return exp, "provided_path", None

    if use_cache:
        with _CACHE_LOCK:
            cached = _SCREENSHOT_CACHE.get(cache_key)
            if cached is not None and _is_valid_screenshot(cached):
                return cached, "memory_cache", None

    default_out = get_screenshot_path(clean, screen_dir=screen_dir)
    if use_cache and _is_valid_screenshot(default_out):
        with _CACHE_LOCK:
            _SCREENSHOT_CACHE[cache_key] = default_out
        return default_out, "screen_dir_existing", None

    capture_err: str | None = None
    if online:
        host_lock = _get_host_lock(cache_key)
        with host_lock:
            if use_cache and _is_valid_screenshot(default_out):
                with _CACHE_LOCK:
                    _SCREENSHOT_CACHE[cache_key] = default_out
                return default_out, "screen_dir_existing", None

            active_fetcher = fetcher
            if active_fetcher is None:
                active_fetcher, capture_err = _get_default_selenium_fetcher()
            if active_fetcher is not None:
                try:
                    captured = active_fetcher(clean, default_out)
                    if captured is None:
                        capture_err = (
                            getattr(active_fetcher, "last_error", None)
                            or "capture_returned_none"
                        )
                except Exception as exc:  # noqa: BLE001
                    captured = None
                    capture_err = f"fetcher_error:{type(exc).__name__}:{exc}"

                if captured is not None and _is_valid_screenshot(captured):
                    cap_path = Path(captured)
                    if cap_path != default_out:
                        default_out.parent.mkdir(parents=True, exist_ok=True)
                        tmp_copy = default_out.with_name(
                            f"{default_out.stem}.{threading.get_ident()}.copy.png"
                        )
                        try:
                            with Image.open(cap_path) as im:
                                im.convert("RGB").save(
                                    tmp_copy, format="PNG", optimize=True
                                )
                            os.replace(tmp_copy, default_out)
                        finally:
                            tmp_copy.unlink(missing_ok=True)
                        cap_path = default_out
                    if _is_valid_screenshot(cap_path):
                        if use_cache:
                            with _CACHE_LOCK:
                                _SCREENSHOT_CACHE[cache_key] = cap_path
                        return cap_path, "selenium_live", None

    if allow_fallback_render:
        rendered = render_fallback_screenshot(
            clean,
            default_out,
            title=fallback_title,
            snippet=fallback_snippet,
        )
        if _is_valid_screenshot(rendered):
            if use_cache:
                with _CACHE_LOCK:
                    _SCREENSHOT_CACHE[cache_key] = rendered
            return rendered, "pillow_fallback", capture_err

    return None, "unavailable", capture_err


"""
Captures or locates screenshots in Screen via Selenium and evaluates visual similarity against the root domain with Pillow.
Input:
- candidate (str): Candidate domain or subdomain to evaluate.
- root_domain (str): Reference root domain used as the visual baseline (default: "").
- online (bool): Whether live Selenium screenshot capture is permitted (default: False).
- screen_dir (str | Path): Base directory for storing and reading screenshots (default: DEFAULT_SCREEN_DIR).
- compare_size (tuple[int, int]): Resolution (width, height) used when comparing images (default: DEFAULT_COMPARE_SIZE).
- candidate_screenshot_path (str | Path | None): Optional explicit screenshot path for the candidate (default: None).
- root_screenshot_path (str | Path | None): Optional explicit screenshot path for the root domain (default: None).
- fetcher (ScreenshotFetcher | None): Optional custom screenshot capture callable (default: None).
- allow_fallback_render (bool): Whether to generate a Pillow fallback image when live capture is unavailable (default: False).
- page_title (str | None): Optional candidate page title for fallback rendering (default: None).
- page_snippet (str | None): Optional candidate page snippet for fallback rendering (default: None).
- root_title (str | None): Optional root page title for fallback rendering (default: None).
- root_snippet (str | None): Optional root page snippet for fallback rendering (default: None).
- use_cache (bool): Whether to use memory and on-disk screenshot caches (default: True).
- weight_base (float): Base scoring weight assigned to this control (default: DEFAULT_WEIGHT_BASE).
- crit_threshold (float): Score threshold at or above which the finding is marked critical (default: DEFAULT_CRIT_THRESHOLD).
- db_path (str | Path | None): Optional SQLite archive path for persisting screenshot path and visual similarity (default: None).
- run_id (int | None): Optional run ID in the SQLite archive to update with visual metrics (default: None).
Output:
- CheckResult: Normalized check result containing status, visual similarity risk score, weight, critical flag, and image paths.
"""
def run_pillow_check(
    candidate: str,
    root_domain: str = "",
    *,
    online: bool = False,
    screen_dir: str | Path = DEFAULT_SCREEN_DIR,
    compare_size: tuple[int, int] = DEFAULT_COMPARE_SIZE,
    candidate_screenshot_path: str | Path | None = None,
    root_screenshot_path: str | Path | None = None,
    fetcher: ScreenshotFetcher | None = None,
    allow_fallback_render: bool = False,
    page_title: str | None = None,
    page_snippet: str | None = None,
    root_title: str | None = None,
    root_snippet: str | None = None,
    use_cache: bool = True,
    weight_base: float = DEFAULT_WEIGHT_BASE,
    crit_threshold: float = DEFAULT_CRIT_THRESHOLD,
    db_path: str | Path | None = None,
    run_id: int | None = None,
) -> CheckResult:
    cand_host = _clean_host(candidate)
    root_host = _clean_host(root_domain)
    out_dir = _resolve_root_screen_dir(screen_dir, root_host)
    scope_key = _cache_scope_key(out_dir, root_host)

    if not cand_host:
        return CheckResult(
            control=CONTROL_NAME,
            status="skipped",
            score=None,
            weight=0.0,
            weight_base=weight_base,
            critical=False,
            crit_threshold=crit_threshold,
            details={
                "candidate": candidate,
                "root_domain": root_host,
                "screen_dir": str(out_dir),
                "reason": "empty_or_invalid_candidate",
            },
        )

    cand_path, cand_source, cand_err = _resolve_or_capture_screenshot(
        cand_host,
        online=online,
        screen_dir=out_dir,
        scope_key=scope_key,
        explicit_path=candidate_screenshot_path,
        fetcher=fetcher,
        allow_fallback_render=allow_fallback_render,
        fallback_title=page_title,
        fallback_snippet=page_snippet,
        use_cache=use_cache,
    )

    if cand_path is None:
        reason = (
            "offline_mode_no_screenshot_in_screen"
            if not online
            else "selenium_capture_failed_or_unavailable"
        )
        return CheckResult(
            control=CONTROL_NAME,
            status="skipped",
            score=None,
            weight=0.0,
            weight_base=weight_base,
            critical=False,
            crit_threshold=crit_threshold,
            details={
                "candidate": cand_host,
                "root_domain": root_host,
                "screen_dir": str(out_dir),
                "candidate_source": cand_source,
                "capture_error": cand_err,
                "reason": reason,
            },
        )

    ref_host = root_host or cand_host
    ref_path, ref_source, ref_err = _resolve_or_capture_screenshot(
        ref_host,
        online=online,
        screen_dir=out_dir,
        scope_key=scope_key,
        explicit_path=(
            candidate_screenshot_path if ref_host == cand_host else root_screenshot_path
        ),
        fetcher=fetcher,
        allow_fallback_render=allow_fallback_render,
        fallback_title=root_title or page_title,
        fallback_snippet=root_snippet or page_snippet,
        use_cache=use_cache,
    )

    if ref_path is None:
        if db_path is not None and run_id is not None:
            update_run(
                db_path,
                int(run_id),
                {"screenshot_path": str(cand_path)},
            )
        return CheckResult(
            control=CONTROL_NAME,
            status="degraded",
            score=None,
            weight=0.0,
            weight_base=weight_base,
            critical=False,
            crit_threshold=crit_threshold,
            details={
                "candidate": cand_host,
                "root_domain": root_host,
                "screen_dir": str(out_dir),
                "screenshot_path": str(cand_path),
                "candidate_source": cand_source,
                "root_source": ref_source,
                "capture_error": ref_err,
                "reason": "root_reference_screenshot_unavailable",
            },
        )

    try:
        visual_sim = compute_visual_similarity(
            ref_path,
            cand_path,
            compare_size=compare_size,
        )
    except Exception as exc:  # noqa: BLE001
        return CheckResult(
            control=CONTROL_NAME,
            status="error",
            score=None,
            weight=0.0,
            weight_base=weight_base,
            critical=False,
            crit_threshold=crit_threshold,
            details={
                "candidate": cand_host,
                "root_domain": root_host,
                "screen_dir": str(out_dir),
                "screenshot_path": str(cand_path),
                "reference_screenshot_path": str(ref_path),
                "error": f"{type(exc).__name__}: {exc}",
            },
        )

    visual_diff = round(_clamp01(1.0 - visual_sim), 4)
    risk_score = visual_sim if cand_host != root_host else 0.0

    if db_path is not None and run_id is not None:
        update_run(
            db_path,
            int(run_id),
            {
                "screenshot_path": str(cand_path),
                "visual_similarity": visual_sim,
            },
        )

    is_degraded = cand_source == "pillow_fallback" or ref_source == "pillow_fallback"
    status = "degraded" if is_degraded else "ok"
    effective_weight = round(weight_base * (0.5 if is_degraded else 1.0), 4)
    is_critical = risk_score >= crit_threshold

    return CheckResult(
        control=CONTROL_NAME,
        status=status,
        score=risk_score,
        weight=effective_weight,
        weight_base=weight_base,
        critical=is_critical,
        crit_threshold=crit_threshold,
        details={
            "candidate": cand_host,
            "root_domain": root_host,
            "screen_dir": str(out_dir),
            "screenshot_path": str(cand_path),
            "reference_screenshot_path": str(ref_path),
            "candidate_source": cand_source,
            "root_source": ref_source,
            "visual_similarity": visual_sim,
            "visual_difference": visual_diff,
            "compare_size": list(compare_size),
        },
    )


@dataclass
class PillowCheckTask:
    """Callable visual similarity check task for parallel worker threads."""

    online: bool = False
    screen_dir: Path = DEFAULT_SCREEN_DIR
    compare_size: tuple[int, int] = DEFAULT_COMPARE_SIZE
    root_screenshot_path: Path | None = None
    fetcher: ScreenshotFetcher | None = None
    allow_fallback_render: bool = False
    root_title: str | None = None
    root_snippet: str | None = None
    use_cache: bool = True
    weight_base: float = DEFAULT_WEIGHT_BASE
    crit_threshold: float = DEFAULT_CRIT_THRESHOLD
    db_path: str | Path | None = None
    cached_paths: dict[str, str | Path] = field(default_factory=dict)

    """
    Executes visual page similarity comparison for a single 'runs' entry dictionary.
    Input:
    - entry (dict[str, Any]): Run entry dictionary containing candidate, target, and optional screenshot or page metadata.
    Output:
    - CheckResult: Normalized visual similarity check result for the entry.
    """
    def __call__(self, entry: dict[str, Any]) -> CheckResult:
        run_id = entry.get("id")
        candidate = str(entry.get("candidate") or "")
        root_domain = str(entry.get("root_domain") or entry.get("target") or "")
        entry_online = (
            self.online
            if "online" not in entry
            else bool(entry.get("online"))
        )

        clean_cand = _clean_host(candidate)
        cand_explicit = (
            entry.get("screenshot_path")
            or self.cached_paths.get(clean_cand)
            or self.cached_paths.get(candidate)
        )

        return run_pillow_check(
            candidate=candidate,
            root_domain=root_domain,
            online=entry_online,
            screen_dir=self.screen_dir,
            compare_size=self.compare_size,
            candidate_screenshot_path=cand_explicit,
            root_screenshot_path=self.root_screenshot_path,
            fetcher=self.fetcher,
            allow_fallback_render=self.allow_fallback_render,
            page_title=entry.get("page_title"),
            page_snippet=entry.get("page_snippet"),
            root_title=self.root_title,
            root_snippet=self.root_snippet,
            use_cache=self.use_cache,
            weight_base=self.weight_base,
            crit_threshold=self.crit_threshold,
            db_path=self.db_path,
            run_id=int(run_id) if run_id is not None else None,
        )