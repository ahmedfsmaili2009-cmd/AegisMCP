"""Optional developer test. Run in a separate Playwright environment."""

from pathlib import Path
import csv
import sys
from playwright.sync_api import sync_playwright


def require(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def test(browser, path, width):
    ctx = browser.new_context(
        viewport={"width": width, "height": 960}, offline=True, accept_downloads=True
    )
    p = ctx.new_page()
    network = []
    errors = []
    p.on("pageerror", lambda e: errors.append(str(e)))
    p.on(
        "request",
        lambda req: network.append(req.url)
        if req.url.startswith(("http:", "https:", "ws:", "wss:"))
        else None,
    )
    p.goto(path.resolve().as_uri())
    p.set_default_timeout(3200)
    require(not errors, errors)

    def fit():
        p.evaluate("document.fonts.ready")
        over = p.evaluate(
            """() => [...document.querySelectorAll('body,main,button,th,td,.card,.hero,h1,h2,small,.seg,.kpi,.group')].filter(e=>e.clientWidth && (e.scrollWidth>e.clientWidth+1 || e.scrollHeight>e.clientHeight+2)).map(e=>[e.tagName,e.className,e.scrollWidth-e.clientWidth,e.textContent.slice(0,45)])"""
        )
        require(not over, (width, over[:5]))

    def tap(a, x, idx=0):
        p.locator('[data-action="' + a + '"][data-value="' + str(x) + '"]').nth(
            idx
        ).click()

    fit()
    if len(sys.argv) > 2 and sys.argv[2] == "shots":
        p.screenshot(path=str(Path.cwd().parent / f"{width}.png"), full_page=True)
    orig = p.locator("h1").inner_text()
    tap("k", 5)
    tap("c", 21)
    tap("v", "masked")
    tap("m", "MLP")
    require(
        orig != p.locator("h1").inner_text()
        and "14" in p.locator(".numeral").inner_text(),
        "filters",
    )
    fit()
    require(p.locator("html").get_attribute("lang") == "en", "english_only")
    require(p.locator("#language").count() == 0, "no_language_toggle")
    tap("tab", 0)
    fit()
    tap("tab", 1)
    fit()
    require(p.locator("#revealed").count() == 0, "premature reveal")
    p.locator("#decision").select_option("1")
    p.locator("#why").fill("  ")
    p.locator("#review button").click()
    require(not p.locator("#revealed").count(), "blank reason")
    p.locator("#why").fill("<b>test</b>")
    p.locator("#review button").click()
    require("<b>" in p.locator("#revealed").inner_text(), "HTML not escaped")
    fit()
    tap("next", "")
    require(not p.locator("#revealed").count(), "decision bleed")
    p.locator("#pick").select_option(index=0)
    require(p.locator("#revealed").count() == 1, "memory")
    tap("clear", "")
    require(not p.locator("#revealed").count(), "memory not cleared")
    tap("tab", 2)
    fit()
    require(p.locator(".roc polyline").count() == 1, "no curve")
    tap("tab", 3)
    fit()
    fixed = p.locator("#ref").inner_text()
    require("44/original/RF/20" in fixed, "wrong snapshot")
    tap("copy", "")
    require(fixed in p.locator("#feedback textarea").input_value(), "copy fallback")
    with p.expect_download() as dl:
        tap("csv", "")
    with open(dl.value.path(), encoding="utf-8-sig") as f:
        require(len(list(csv.DictReader(f))) == 48, "CSV length")
    p.evaluate("window.print=()=>{window.printCalled=true}")
    tap("print", "")
    require(p.evaluate("window.printCalled"), "print")
    require(len(p.pdf(format="A4")) > 8000, "print rendering")
    tap("tab", 0)
    tap("k", 10)
    tap("tab", 3)
    require(p.locator("#ref").inner_text() == fixed, "filters changed evidence")
    require(not network and not errors, (network, errors))
    print(
        "PASS",
        path.name,
        width,
        "en-only 4 views, guided practice, reset, CSV, PDF, snapshot, network=0, overflow=0",
        flush=True,
    )
    ctx.close()


if __name__ == "__main__":
    targets = [Path("Preview.html")]
    if len(sys.argv) > 1:
        targets.append(Path(sys.argv[1]))
    with sync_playwright() as pw:
        b = pw.chromium.launch(
            executable_path=__import__("os").environ.get("AEGIS_CHROMIUM"),
            args=["--disable-gpu"],
        )
        print("Chromium", b.version)
        for f in targets:
            for w in [1366, 768, 360]:
                test(b, f, w)
        b.close()
