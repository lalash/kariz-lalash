import { expect, test } from "@playwright/test";
import { goTo, signIn } from "./helpers";
import { freePort } from "./stack";

// A server added with an agents port of its own: a bad port is refused in the page, a free one
// gives a code, and the server waits in the list with its port on its card.
test("a server can be added with an agents port of its own", async ({ page }) => {
  await signIn(page);
  await goTo(page, "servers");
  await page.locator(".page-band .btn-primary").click();
  const dialog = page.getByRole("dialog");
  await dialog.locator("#add-name").fill("own-port");
  const port = dialog.getByLabel("Agents port (optional)");
  const make = dialog.getByRole("button", { name: /Make a join code/i });

  await port.fill("65535");
  await expect(dialog.getByText(/A port is a number from 1 to 65534/)).toBeVisible();
  await expect(make).toBeDisabled();

  const free = await freePort();
  await port.fill(String(free));
  // The ports to open follow the port typed.
  await expect(dialog.locator("code", { hasText: String(free) }).first()).toBeVisible();
  await make.click();
  const shown = await page.locator("pre.code").first().innerText();
  expect(/kz1_[A-Za-z0-9_-]+/.test(shown), "a join code is shown").toBeTruthy();
  await page.keyboard.press("Escape");

  const card = page.locator("li.srv", { hasText: "own-port" });
  await expect(card.getByText(`agents port ${free}`)).toBeVisible();
});

// Over a GRE or VXLAN link the server's agent can dial a port of its own across the link too.
test("the agents port can be set for a server added over a GRE or VXLAN link", async ({ page }) => {
  await signIn(page);
  await goTo(page, "servers");
  await page.locator(".page-band .btn-primary").click();
  const dialog = page.getByRole("dialog");
  for (const way of [/Over a GRE link/, /Over a VXLAN link/]) {
    await dialog.locator(".join-way", { hasText: way }).click();
    const port = dialog.getByLabel("Agents port (optional)");
    await port.fill("65535");
    await expect(dialog.getByText(/A port is a number from 1 to 65534/)).toBeVisible();
    await expect(dialog.getByRole("button", { name: /Make a join code/i })).toBeDisabled();
    await port.fill("");
  }
});

// More than one way at once: each card adds its way after the others, and the order can be changed.
test("a server can be added with several ways to the panel, in an order", async ({ page }) => {
  await signIn(page);
  await goTo(page, "servers");
  await page.locator(".page-band .btn-primary").click();
  const dialog = page.getByRole("dialog");
  const rows = dialog.locator(".route-list li");
  const make = dialog.getByRole("button", { name: /Make a join code/i });
  await expect(rows).toHaveText([/Direct \(internet\)/]);
  await dialog.locator(".join-way", { hasText: /Through a proxy/ }).click();
  await expect(rows).toHaveText([/Direct \(internet\)/, /Proxy/]);
  await expect(make).toBeDisabled();
  await dialog.locator("#add-proxy").fill("socks5://127.0.0.1:10808");
  await dialog.getByRole("button", { name: /^Earlier: Proxy/ }).click();
  await expect(rows).toHaveText([/Proxy/, /Direct \(internet\)/]);
  await make.click();
  const shown = await page.locator("pre.code").first().innerText();
  const code = /kz1_([A-Za-z0-9_-]+)/.exec(shown)?.[1] ?? "";
  const ways = JSON.parse(Buffer.from(code, "base64url").toString("utf8")).r as { kind: string }[];
  expect(ways.map((w) => w.kind)).toEqual(["proxy", "direct"]);
});
