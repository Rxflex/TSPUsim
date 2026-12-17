// Ready-made exchanges. Each one replays a known case through a profile.
// Their labels and hints live in the dictionaries under pg.presets.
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
  expect: Expect;
  profile: string;
  exchange: Partial<Exchange>;
}

export interface PresetGroup {
  /** Key of the group title in the dictionary. */
  id: "tunnels" | "sni" | "older";
  presets: Preset[];
}

const DC = "datacenter-2026.toml";
const HOSTING = "198.51.100.7";

export const PRESET_GROUPS: PresetGroup[] = [
  {
    id: "tunnels",
    presets: [
      {
        id: "reality-listed",
        expect: "blocked",
        profile: DC,
        exchange: { sni: "www.microsoft.com", server: HOSTING, server_bytes: 65536 },
      },
      {
        id: "reality-spared",
        expect: "passes",
        profile: DC,
        exchange: { sni: "www.samsung.com", server: HOSTING, server_bytes: 65536 },
      },
      {
        id: "selfsteal",
        expect: "frozen",
        profile: DC,
        exchange: { sni: "vpn.example.net", server: HOSTING, server_bytes: 65536 },
      },
      {
        id: "hysteria",
        expect: "passes",
        profile: DC,
        exchange: { sni: "www.samsung.com", carrier: "quic", server: HOSTING, server_bytes: 65536 },
      },
    ],
  },
  {
    id: "sni",
    presets: [
      {
        id: "dc",
        expect: "blocked",
        profile: DC,
        exchange: { server: "203.0.113.200", split: 100, post_quantum: true },
      },
      {
        id: "disorder",
        expect: "passes",
        profile: DC,
        exchange: { server: "203.0.113.200", split: 100, out_of_order: true, post_quantum: true },
      },
      {
        id: "records",
        expect: "passes",
        profile: DC,
        exchange: { server: "203.0.113.200", record_split: 40 },
      },
      {
        id: "ech",
        expect: "blocked",
        profile: DC,
        exchange: { sni: "cloudflare-ech.com", server: "203.0.113.10", ech: true },
      },
    ],
  },
  {
    id: "older",
    presets: [
      {
        id: "blocked",
        expect: "reset",
        profile: "tspu-2022.toml",
        exchange: { sni: "twitter.com" },
      },
      {
        id: "split",
        expect: "passes",
        profile: "tspu-2022.toml",
        exchange: { sni: "instagram.com", split: 100, post_quantum: true },
      },
      {
        id: "quic",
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
        expect: "passes",
        profile: "tspu-2026-mobile.toml",
        exchange: { sni: "ok.ru", server: "203.0.113.66", post_quantum: true, server_bytes: 65536 },
      },
    ],
  },
];

export const PRESETS = PRESET_GROUPS.flatMap((g) => g.presets);
