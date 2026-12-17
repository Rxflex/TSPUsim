// Ready-made exchanges. Each one replays a known case through a profile.
import type { Exchange } from "./model";

export const BASE: Exchange = {
  sni: "twitter.com",
  carrier: "tcp",
  port: 443,
  server: "198.51.100.7",
  split: 0,
  out_of_order: false,
  record_split: 0,
  ech: false,
  fake_sni: "",
  post_quantum: false,
  server_bytes: 32768,
  client_bytes: 0,
};

export type Expect = "passes" | "blocked" | "frozen" | "reset";

export interface Preset {
  id: string;
  label: string;
  hint: string;
  expect: Expect;
  profile: string;
  exchange: Partial<Exchange>;
}

export interface PresetGroup {
  title: string;
  presets: Preset[];
}

const DC = "datacenter-2026.toml";
const HOSTING = "198.51.100.7";

export const PRESET_GROUPS: PresetGroup[] = [
  {
    title: "Tunnels on foreign hosting, measured",
    presets: [
      {
        id: "reality-listed",
        label: "Reality, listed target",
        hint: "SNI www.microsoft.com to a VPS: the hello is dropped",
        expect: "blocked",
        profile: DC,
        exchange: { sni: "www.microsoft.com", server: HOSTING, server_bytes: 65536 },
      },
      {
        id: "reality-spared",
        label: "Reality, spared target",
        hint: "SNI www.samsung.com: the freeze lets it go",
        expect: "passes",
        profile: DC,
        exchange: { sni: "www.samsung.com", server: HOSTING, server_bytes: 65536 },
      },
      {
        id: "selfsteal",
        label: "SelfSteal",
        hint: "The server's own name: frozen after ~25 packets",
        expect: "frozen",
        profile: DC,
        exchange: { sni: "vpn.example.net", server: HOSTING, server_bytes: 65536 },
      },
      {
        id: "hysteria",
        label: "QUIC tunnel, spared name",
        hint: "Hysteria-style QUIC with www.samsung.com",
        expect: "passes",
        profile: DC,
        exchange: { sni: "www.samsung.com", carrier: "quic", server: HOSTING, server_bytes: 65536 },
      },
    ],
  },
  {
    title: "The SNI list, measured",
    presets: [
      {
        id: "dc",
        label: "Split hello",
        hint: "Two segments are joined: still dropped",
        expect: "blocked",
        profile: DC,
        exchange: { server: "203.0.113.200", split: 100, post_quantum: true },
      },
      {
        id: "disorder",
        label: "Halves out of order",
        hint: "Second half first: passes",
        expect: "passes",
        profile: DC,
        exchange: { server: "203.0.113.200", split: 100, out_of_order: true, post_quantum: true },
      },
      {
        id: "records",
        label: "Two TLS records",
        hint: "Records in one segment: passes",
        expect: "passes",
        profile: DC,
        exchange: { server: "203.0.113.200", record_split: 40 },
      },
      {
        id: "ech",
        label: "ECH",
        hint: "Encrypted Client Hello to Cloudflare",
        expect: "blocked",
        profile: DC,
        exchange: { sni: "cloudflare-ech.com", server: "203.0.113.10", ech: true },
      },
    ],
  },
  {
    title: "Older profiles",
    presets: [
      {
        id: "blocked",
        label: "Blocked SNI, 2022",
        hint: "A listed name in one packet",
        expect: "reset",
        profile: "tspu-2022.toml",
        exchange: { sni: "twitter.com" },
      },
      {
        id: "split",
        label: "Split hello, 2022",
        hint: "The old box read only the first segment",
        expect: "passes",
        profile: "tspu-2022.toml",
        exchange: { sni: "instagram.com", split: 100, post_quantum: true },
      },
      {
        id: "quic",
        label: "QUIC + decoy",
        hint: "A fake Initial before the real one",
        expect: "passes",
        profile: "community-2026.toml",
        exchange: {
          sni: "x.com",
          carrier: "quic",
          server: "203.0.113.10",
          fake_sni: "www.google.com",
          server_bytes: 8192,
        },
      },
      {
        id: "bridge",
        label: "Mobile bridge",
        hint: "2026 mobile allowlist bridge",
        expect: "passes",
        profile: "tspu-2026-mobile.toml",
        exchange: { sni: "ok.ru", server: "203.0.113.66", post_quantum: true, server_bytes: 65536 },
      },
    ],
  },
];

export const PRESETS = PRESET_GROUPS.flatMap((g) => g.presets);
