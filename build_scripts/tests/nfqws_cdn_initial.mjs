// Offline QUIC v1 fixture for nfqws_cdn_native.py. RFC 9001 sections
// 5.2–5.4. No traffic, browser, keys or data from actual connections.
import { createCipheriv, createHmac } from "node:crypto"
const hex = value => Buffer.from(value, "hex")
const join = (...parts) => Buffer.concat(parts)
const u16 = n => Buffer.from([n >> 8, n & 255])
const vector = data => join(u16(data.length), data)
const extension = (type, data) => join(u16(type), vector(data))
const name = Buffer.from("r1.googlevideo.com")
const extensions = join(
  extension(0, vector(join(hex("00"), vector(name)))),
  extension(43, hex("020304")),
  extension(16, hex("0003026833")),
  extension(57, hex("0f00"))
)
const body = join(hex("0303"), Buffer.alloc(32, 42), hex("00000213010100"), vector(extensions))
const hello = join(hex("0100"), vector(body))
const crypto = join(hex("0600"), u16(0x4000 + hello.length), hello)
const dcid = hex("8394c8f03e515708")
const salt = hex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
const hmac = (key, data) => createHmac("sha256", key).update(data).digest()
function expand(key, label, size) {
  const text = Buffer.from("tls13 " + label)
  return hmac(key, join(u16(size), Buffer.from([text.length]), text, hex("0001"))).subarray(0,size)
}
const secret = expand(hmac(salt,dcid), "client in", 32)
const header = join(hex("c30000000108"),dcid,hex("0000"))
const size = 1200-header.length-2
// Packet number zero, so the nonce is the initial IV.
const aad = join(header,u16(0x4000+size),Buffer.alloc(4))
const plain = join(crypto,Buffer.alloc(size-4-16-crypto.length))
const cipher = createCipheriv("aes-128-gcm",expand(secret,"quic key",16),expand(secret,"quic iv",12))
cipher.setAAD(aad)
const payload = join(cipher.update(plain),cipher.final(),cipher.getAuthTag())
const hp = createCipheriv("aes-128-ecb",expand(secret,"quic hp",16),null)
const mask = hp.update(payload.subarray(0,16))
aad[0] ^= mask[0] & 15
for(let i=0;i<4;i++) aad[aad.length-4+i] ^= mask[1+i]
console.log(join(aad,payload).toString("hex"))
