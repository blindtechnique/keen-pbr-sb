import Markdown from "react-markdown"

function releaseLink(value: string, channel?: string): string {
  const branch = channel === "alpha" ? "alpha" : "main"
  const base = `https://github.com/blindtechnique/keen-pbr-sb/blob/${branch}/CHANGELOG.md`
  if (!value || /[\\\s]/.test(value) || value.startsWith("//")) return ""
  try {
    const url = new URL(value, base)
    return url.protocol === "https:" && !url.username && !url.password
      ? url.href
      : ""
  } catch {
    return ""
  }
}

// GitHub descriptions and the branch journal are untrusted Markdown. Render
// text through React, never raw HTML, and never fetch remote media on open.
export default function ReleaseMarkdown({
  text,
  channel,
}: {
  text: string
  channel?: string
}) {
  return (
    <div className="min-w-0 space-y-2 text-sm [overflow-wrap:anywhere] [&_blockquote]:text-muted-foreground [&_code]:font-mono [&_h1]:font-semibold [&_h2]:mt-4 [&_h2]:font-semibold [&_h2:first-child]:mt-0 [&_h3]:font-medium [&_li]:my-1 [&_ol]:list-decimal [&_ol]:pl-5 [&_pre]:overflow-x-auto [&_pre]:whitespace-pre-wrap [&_ul]:list-disc [&_ul]:pl-5">
      <Markdown
        skipHtml
        disallowedElements={["img"]}
        urlTransform={(value) => releaseLink(value, channel)}
        components={{
          a: ({ href, children }) =>
            href ? (
              <a
                href={href}
                target="_blank"
                rel="noopener noreferrer"
                className="text-primary underline underline-offset-4"
              >
                {children}
              </a>
            ) : (
              <>{children}</>
            ),
        }}
      >
        {text}
      </Markdown>
    </div>
  )
}
