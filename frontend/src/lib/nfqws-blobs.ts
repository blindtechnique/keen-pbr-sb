import type { NfqwsConfigForm } from "./nfqws-config"
import { blocks } from "./nfqws-studio"

const sections = ["NFQWS_BASE_ARGS", ...blocks, "NFQWS_ARGS_IPSET"] as const
type Section = (typeof sections)[number]
type Declaration = { section: Section; start: number; path: string }
const directory = "/opt/etc/nfqws2/blobs/"

export function blobFilename(name: string) {
  return name.length <= 128 && /^[\w-][\w.-]*\.bin$/.test(name)
}

// Only resolve explicit, unique file bindings. Never rewrite a built-in,
// a hex payload, an indirect shell expression or a disabled profile by name.
export function activeBlobs(form: NfqwsConfigForm) {
  const declarations = new Map<string, Declaration | null>()
  const used = new Map<string, Set<Section>>()
  for (const section of sections) {
    const profiles: string[][] = [[]]
    for (const match of form[section].matchAll(/^[ \t]*#.*$|\S+/gm)) {
      const word = match[0]
      if (/^--new(?:=|$)/.test(word)) profiles.push([])
      profiles[profiles.length - 1].push(word)
      const binding = /^--blob=([\w.-]+):(.+)$/.exec(word)
      if (!binding) continue
      const [, alias, value] = binding
      const path = value.slice(1)
      const valid =
        value.startsWith("@" + directory) &&
        blobFilename(path.slice(directory.length))
      declarations.set(
        alias,
        !declarations.has(alias) && valid
          ? { section, start: match.index + word.length - path.length, path }
          : null
      )
    }
    for (const words of profiles) {
      if (words.includes("--skip")) continue
      for (const word of words) {
        if (!word.startsWith("--lua-desync=")) continue
        for (const ref of word.matchAll(/:blob=([\w.-]+)(?=:|$)/g)) {
          const alias = ref[1]
          if (/^0x/i.test(alias)) continue
          const entries = used.get(alias) ?? new Set<Section>()
          entries.add(section)
          used.set(alias, entries)
        }
      }
    }
  }
  return [...used].flatMap(([alias, references]) => {
    const binding = declarations.get(alias)
    return binding
      ? [
          {
            alias,
            ...binding,
            file: binding.path.slice(directory.length),
            references: [...references],
          },
        ]
      : []
  })
}

export function changeBlob(
  form: NfqwsConfigForm,
  alias: string,
  file: string,
  choices: readonly string[]
) {
  if (!blobFilename(file) || !choices.includes(file)) return form
  const binding = activeBlobs(form).find((b) => b.alias === alias)
  if (!binding || file === binding.file) return form
  const { section, start, path } = binding
  const value = form[section]
  return {
    ...form,
    [section]:
      value.slice(0, start) +
      directory +
      file +
      value.slice(start + path.length),
  }
}

export function blobBindingsChanged(
  form: NfqwsConfigForm | null,
  base: NfqwsConfigForm | null
) {
  if (!form || !base) return false
  const original = new Map(activeBlobs(base).map((b) => [b.alias, b.path]))
  return activeBlobs(form).some(
    (b) => original.has(b.alias) && original.get(b.alias) !== b.path
  )
}
