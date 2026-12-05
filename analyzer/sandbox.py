import json

import os

import re

import urllib.parse

from typing import Any, Dict


import requests as http_requests


class SandboxAnalysisError(Exception):

    pass


DEFAULT_BROWSERLESS_BASE_URL = "https://production-sfo.browserless.io"

DEFAULT_BROWSERLESS_TOKEN = "2VMYsMrwkslXaUT5e2a1daa283e833939394b0060811d02e0"


_BROWSERLESS_FUNCTION_CODE = """
export default async ({ page, context }) => {
  await page.setViewport({ width: 1440, height: 900 });
  page.setDefaultTimeout(context.timeoutMs);

  const redirectChain = [];
  const pushUrl = (u) => {
    if (u && (!redirectChain.length || redirectChain[redirectChain.length - 1] !== u)) {
      redirectChain.push(u);
    }
  };

  page.on("framenavigated", (frame) => {
    if (frame === page.mainFrame()) {
      pushUrl(frame.url());
    }
  });

  const response = await page.goto(context.url, {
    waitUntil: "domcontentloaded",
    timeout: context.timeoutMs,
  });

  await page.waitForNetworkIdle({ timeout: 6000 }).catch(() => {});
  await new Promise((r) => setTimeout(r, 800));
  pushUrl(page.url());

  const finalUrl = page.url();
  let title = "(No title)";
  try {
    title = (await page.title()) || "(No title)";
  } catch (e) {
    title = "(No title)";
  }

  const pageMetrics = await page.evaluate(() => {
    const forms = Array.from(document.querySelectorAll("form"));
    const scripts = Array.from(document.querySelectorAll("script[src]"));
    const externalScripts = scripts.filter((s) => {
      const src = s.getAttribute("src") || "";
      return src.startsWith("http://") || src.startsWith("https://") || src.startsWith("//");
    }).length;
    const passwordInputs = document.querySelectorAll('input[type="password"]').length;
    const emailInputs = document.querySelectorAll('input[type="email"]').length;
    const authHints = forms.filter((form) => {
      const blob = `${form.getAttribute("id") || ""} ${form.getAttribute("name") || ""} ${form.getAttribute("action") || ""} ${form.innerText || ""}`.toLowerCase();
      return /login|log in|signin|sign in|verify|account|password/.test(blob);
    }).length;
    const text = (document.body?.innerText || "").slice(0, 50000);
    return {
      form_count: forms.length,
      password_input_count: passwordInputs,
      email_input_count: emailInputs,
      form_auth_hint_count: authHints,
      external_script_count: externalScripts,
      text_excerpt: text,
    };
  });

  let screenshotB64 = "";
  try {
    screenshotB64 = await page.screenshot({
      fullPage: true,
      type: "png",
      encoding: "base64",
    });
  } catch (e) {
    screenshotB64 = await page
      .screenshot({
        fullPage: false,
        type: "png",
        encoding: "base64",
      })
      .catch(() => "");
  }

  return {
    final_url: finalUrl,
    title,
    status_code: response ? response.status() : null,
    redirect_chain: redirectChain,
    page_metrics: pageMetrics,
    screenshot_b64: screenshotB64 || "",
  };
};
""".strip()


def _get_browserless_config() -> tuple[str, str]:

    base_url = (

        os.environ.get("BROWSERLESS_BASE_URL") or DEFAULT_BROWSERLESS_BASE_URL

    ).rstrip("/")

    token = (

        os.environ.get("BROWSERLESS_TOKEN")

        or os.environ.get("BROWSERLESS_API_KEY")

        or DEFAULT_BROWSERLESS_TOKEN

    ).strip()

    if not token:

        raise SandboxAnalysisError("Browserless API token is not configured.")

    return base_url, token


def run_in_sandbox(

    target_url: str,

    timeout_ms: int = 30000,

) -> Dict[str, Any]:

    """
    Execute an untrusted URL inside Browserless.io's remote isolated browser
    over pure HTTPS REST API (/function), without any local Playwright/Node
    driver or Chromium binary.
    """

    base_url, token = _get_browserless_config()

    launch_param = urllib.parse.quote(json.dumps({"acceptInsecureCerts": True}))

    endpoint = f"{base_url}/function?token={urllib.parse.quote(token)}&launch={launch_param}"


    try:

        resp = http_requests.post(

            endpoint,

            json={

                "code": _BROWSERLESS_FUNCTION_CODE,

                "context": {

                    "url": target_url,

                    "timeoutMs": timeout_ms,

                },

            },

            timeout=(timeout_ms / 1000.0) + 15.0,

        )

    except http_requests.Timeout:

        raise SandboxAnalysisError("Timed out while loading the URL in the isolated browser.")

    except http_requests.RequestException as exc:

        message = re.sub(r"token=[^&\s]+", "token=***", str(exc))

        message = re.sub(r"\s+", " ", message).strip()

        raise SandboxAnalysisError(f"Browserless connection error: {message[:250]}")


    if resp.status_code != 200:

        err_detail = ""

        try:

            err_json = resp.json()

            err_detail = str(err_json.get("error") or err_json.get("message") or resp.text)

        except Exception:

            err_detail = resp.text or f"HTTP {resp.status_code}"

        err_detail = re.sub(r"\s+", " ", err_detail).strip()

        if "timeout" in err_detail.lower() or "timed out" in err_detail.lower():

            raise SandboxAnalysisError("Timed out while loading the URL in the isolated browser.")

        raise SandboxAnalysisError(f"Browserless sandbox error ({resp.status_code}): {err_detail[:250]}")


    try:

        payload = resp.json()

    except ValueError as exc:

        raise SandboxAnalysisError(f"Invalid response from isolated browser: {str(exc)[:150]}")


    redirect_chain = payload.get("redirect_chain") or []

    page_metrics = payload.get("page_metrics") or {}

    screenshot_b64 = payload.get("screenshot_b64") or ""

    screenshot_uri = f"data:image/png;base64,{screenshot_b64}" if screenshot_b64 else ""


    return {

        "final_url": payload.get("final_url") or target_url,

        "title": payload.get("title") or "(No title)",

        "status_code": payload.get("status_code"),

        "screenshot_path": screenshot_uri,

        "redirect_chain": redirect_chain,

        "redirect_count": max(0, len(redirect_chain) - 1),

        "form_count": int(page_metrics.get("form_count", 0)),

        "password_input_count": int(page_metrics.get("password_input_count", 0)),

        "email_input_count": int(page_metrics.get("email_input_count", 0)),

        "form_auth_hint_count": int(page_metrics.get("form_auth_hint_count", 0)),

        "external_script_count": int(page_metrics.get("external_script_count", 0)),

        "text_excerpt": str(page_metrics.get("text_excerpt", "")),

    }
