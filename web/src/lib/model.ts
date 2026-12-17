// The model compiled to WebAssembly by web/build.sh into public/pkg/.
// It is loaded at run time, so the bundle does not need it to build.

export interface Profile {
  path: string;
  name: string;
  description: string;
  text: string;
}

export type Verdict = "pass" | "drop" | "rewrite" | "held";

export interface Packet {
  at: number;
  upstream: boolean;
  note: string;
  size: number;
  verdict: Verdict;
}

export interface ModelEvent {
  at: number;
  kind: string;
  flow: string;
  message: string;
  rule?: string;
  reference?: string;
}

export interface Report {
  profile: string;
  local_time: string;
  packets: Packet[];
  events: ModelEvent[];
  skipped?: number;
}

export interface Exchange {
  sni: string;
  carrier: "tcp" | "quic";
  port: number;
  server: string;
  split: number;
  out_of_order: boolean;
  record_split: number;
  ech: boolean;
  fake_sni: string;
  post_quantum: boolean;
  server_bytes: number;
  client_bytes: number;
}

interface Bindings {
  default: () => Promise<unknown>;
  profiles: () => string;
  analyze: (path: string, text: string, bytes: Uint8Array, clock: string) => string;
  craft: (path: string, text: string, exchange: string, clock: string, now: number) => string;
}

export class Model {
  private readonly wasm: Bindings;

  private constructor(wasm: Bindings) {
    this.wasm = wasm;
  }

  static async load(): Promise<Model> {
    const url = new URL("pkg/tspu_web.js", document.baseURI).href;
    const wasm = (await import(/* @vite-ignore */ url)) as Bindings;
    await wasm.default();
    return new Model(wasm);
  }

  profiles(): Profile[] {
    return JSON.parse(this.wasm.profiles()) as Profile[];
  }

  craft(profile: Profile, text: string, exchange: Exchange, clock: string): Report {
    const json = this.wasm.craft(profile.path, text, JSON.stringify(exchange), clock, Date.now() / 1000);
    return JSON.parse(json) as Report;
  }

  analyze(profile: Profile, text: string, capture: Uint8Array, clock: string): Report {
    return JSON.parse(this.wasm.analyze(profile.path, text, capture, clock)) as Report;
  }
}

export const MAX_CAPTURE = 64 * 1024 * 1024;

export async function sampleCapture(): Promise<Uint8Array> {
  const res = await fetch(new URL("pkg/lab-sample.pcap", document.baseURI));
  return new Uint8Array(await res.arrayBuffer());
}
