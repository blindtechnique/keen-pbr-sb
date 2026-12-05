import { expect, test } from "bun:test"
import { renderToStaticMarkup } from "react-dom/server"
import ReleaseMarkdown from "../src/components/settings/release-markdown"

test("update notes render headings, lists, code and links in the selected channel", () => {
  for (const [channel, branch] of [["alpha", "alpha"], ["stable", "main"]]) {
    const text = "## Changes\n\n- **Fix** `foo` [guide](docs/help.md#install)"
    const html = renderToStaticMarkup(
      <ReleaseMarkdown channel={channel} text={text} />,
    )
    expect(html).toContain("<h2>Changes</h2>")
    expect(html).toContain("<li><strong>Fix</strong> <code>foo</code>")
    expect(html).toContain(`/blob/${branch}/docs/help.md#install`)
    expect(html).toContain('rel="noopener noreferrer"')
  }
})

test("remote release text cannot inject HTML, fetch images or make unsafe links clickable", () => {
  const text = [
    "[safe](https://example.org/guide)",
    "[script](javascript:alert%281%29)",
    "[data](data:text/html,evil)",
    "[login](https://user:pass@example.org/)",
    "[relative](//example.org/)",
    "![pixel](https://example.org/image.png)",
    '<img src="x" onerror="alert(1)"><script>alert(2)</script>',
  ].join("\n\n")
  const html = renderToStaticMarkup(<ReleaseMarkdown text={text} />)
  expect(html.match(/<a /g)).toHaveLength(1)
  expect(html).toContain('href="https://example.org/guide"')
  expect(html).not.toMatch(/<img|<script|onerror|javascript:|data:text|user:pass/)
})
