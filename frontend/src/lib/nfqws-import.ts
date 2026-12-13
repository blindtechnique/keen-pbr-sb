// Only rewrite recognized file arguments. Do not execute shell, resolve
// arbitrary paths, touch remote files or move keen-pbr's private reporter.
export function prepareNfqwsImport(text: string) {
  const source = text.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n")
  if (
    source.includes("\0") ||
    !/^\s*NFQWS_(?:BASE_)?ARGS(?:_\w+)?=/m.test(source)
  )
    return null
  const replacements = new Map<string, string>()
  const content = source.replace(/^(?![ \t]*#)[^\n]*/gm, (line) =>
    line.replace(
      /(^|[\s"'])(--lua-init=@|--blob=[\w.-]+:@)(\/opt\/usr\/share\/keen-pbr\/nfqws-(lua|blobs)\/([\w.-]+))(?=$|[\s"'])/g,
      (original, space, flag, path, dir, file) => {
        if (
          dir === "lua"
            ? flag !== "--lua-init=@" ||
              !/^zapret-[\w.-]+\.lua(?:\.gz)?$/.test(file)
            : !flag.startsWith("--blob=") || !/^[\w.-]+\.bin$/.test(file)
        )
          return original
        const target = "/opt/etc/nfqws2/" + dir + "/" + file
        replacements.set(path, target)
        return space + flag + target
      }
    )
  )
  return { content, replacements: Array.from(replacements.entries()) }
}

export function newStrategyNameAllowed(
  name: string,
  reserved: readonly string[]
) {
  return (
    /^[a-zA-Z0-9._() -]{1,80}$/.test(name) &&
    name !== "." &&
    name !== ".." &&
    !Object.hasOwn(Object.prototype, name) &&
    !reserved.includes(name)
  )
}
