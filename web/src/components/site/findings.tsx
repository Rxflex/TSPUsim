import { ArrowUpRight } from "lucide-react";
import { MagicCard } from "@/components/ui/magic-card";
import { NumberTicker } from "@/components/ui/number-ticker";
import { STUDY } from "@/lib/links";

const STATS = [
  { value: 25, suffix: "", label: "packets with data before a flow to foreign hosting goes silent" },
  { value: 2, suffix: "", label: "random-looking flows to one port pass; the third is dropped" },
  { value: 3, suffix: "", label: "hops out from the VPS: a decoy with TTL 3 already reaches the box" },
  { value: 20, suffix: "+", label: "borrowed names dropped on foreign hosting, Reality targets among them" },
];

const FINDINGS = [
  {
    title: "The SNI list only bites on 443",
    body: "Listed names are dropped on port 443 and pass on 8443 or a high port. HTTP Host is checked on 80.",
    href: `${STUDY}/blocking.md`,
  },
  {
    title: "Reassembly, but not of everything",
    body: "A hello split in two segments is joined and dropped. Sent second half first, it passes.",
    href: `${STUDY}/parsing.md`,
  },
  {
    title: "Foreign hosting freezes",
    body: "Flows to Hetzner, Vultr and OVH stop after about 25 data packets, both ways, unless the SNI is on an allowlist.",
    href: `${STUDY}/hosting.md`,
  },
  {
    title: "Borrowed names are a list",
    body: "www.microsoft.com or dl.google.com towards foreign hosting is dropped, over TLS and QUIC alike. www.samsung.com is not.",
    href: `${STUDY}/hosting.md#borrowed-names-on-foreign-hosting`,
  },
  {
    title: "SelfSteal is frozen like anything else",
    body: "A server's own name is not on the allowlist, so a SelfSteal flow stops after the same ~25 packets.",
    href: `${STUDY}/hosting.md`,
  },
  {
    title: "VPN handshakes pass, flows do not last",
    body: "WireGuard and OpenVPN handshakes go through by signature; every UDP flow to hosting gets 12 datagrams each way.",
    href: `${STUDY}/classifier.md#vpn-protocols`,
  },
];

export function Findings() {
  return (
    <section id="findings" className="mx-auto max-w-7xl scroll-mt-16 px-4 py-20 sm:px-6">
      <div className="mb-10 max-w-2xl">
        <p className="mb-2 text-sm text-primary">Field study, December 2026</p>
        <h2 className="text-3xl font-semibold tracking-tight sm:text-4xl">What the box does, measured</h2>
        <p className="mt-3 text-muted-foreground">
          From a VPS in a Russian datacenter, against public services and a server of ours in France. Every number below
          has a page in the study with the raw runs.
        </p>
      </div>
      <dl className="mb-12 grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-border bg-border lg:grid-cols-4">
        {STATS.map((s) => (
          <div key={s.label} className="flex flex-col gap-2 bg-card p-5">
            <dd className="text-4xl font-semibold tabular-nums text-primary">
              <NumberTicker value={s.value} className="text-primary" />
              {s.suffix}
            </dd>
            <dt className="text-sm text-muted-foreground">{s.label}</dt>
          </div>
        ))}
      </dl>
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {FINDINGS.map((f) => (
          <a
            key={f.title}
            href={f.href}
            className="group rounded-xl focus-visible:outline-2 focus-visible:outline-ring"
          >
            <MagicCard className="h-full rounded-xl" gradientColor="oklch(0.72 0.13 50 / 0.12)">
              <div className="flex h-full flex-col gap-2 p-5">
                <h3 className="flex items-start justify-between gap-3 font-medium">
                  {f.title}
                  <ArrowUpRight className="size-4 shrink-0 text-muted-foreground transition-colors group-hover:text-primary" />
                </h3>
                <p className="text-sm text-muted-foreground">{f.body}</p>
              </div>
            </MagicCard>
          </a>
        ))}
      </div>
    </section>
  );
}
