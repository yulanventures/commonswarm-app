import { createHash, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { LoopbackWsEffectRpcTransport } from "./client.js";
import { verifyReadinessAndExchangeOnSingleConnection, type VerifyReadinessAndExchangeOptions } from "./embedded-launcher.js";

// Desktop bootstrap replaces previous sessions with the same subject and method.
// A DPoP settings session coexists with the broker's orchestration-only bearer.
export async function openLocalOwnerSession(
  options: VerifyReadinessAndExchangeOptions,
): Promise<LoopbackWsEffectRpcTransport> {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const header = Buffer.from(JSON.stringify({
    alg: "ES256", typ: "dpop+jwt", jwk: publicKey.export({ format: "jwk" }),
  })).toString("base64url");
  const origin = `http://127.0.0.1:${options.port}`;
  const proof = (method: string, path: string, token?: string) => {
    const payload = Buffer.from(JSON.stringify({
      jti: randomUUID(), iat: Math.floor(Date.now() / 1000), htm: method, htu: origin + path,
      ...(token ? { ath: createHash("sha256").update(token).digest("base64url") } : {}),
    })).toString("base64url");
    const signed = header + "." + payload;
    const signature = sign("sha256", Buffer.from(signed), { key: privateKey, dsaEncoding: "ieee-p1363" });
    // The pinned verifier accepts canonical (low-S) P-256 signatures.
    const n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
    const s = BigInt("0x" + signature.subarray(32).toString("hex"));
    if (s > n / 2n) Buffer.from((n - s).toString(16).padStart(64, "0"), "hex").copy(signature, 32);
    return signed + "." + signature.toString("base64url");
  };
  const { accessToken } = await verifyReadinessAndExchangeOnSingleConnection({
    ...options, dpopProof: proof("POST", "/oauth/token"),
  });
  return new LoopbackWsEffectRpcTransport({
    endpointUrl: origin, sessionToken: accessToken,
    webSocketFactory: (url, { headers }) => {
      const Ws = WebSocket as unknown as new (url: string, init: { headers: Record<string, string> }) => WebSocket;
      return new Ws(url, { headers: {
        ...headers, Authorization: `DPoP ${accessToken}`, DPoP: proof("GET", "/ws", accessToken),
      } });
    },
  });
}
