// State of the playground: the loaded model, the chosen profile and its
// text, the traffic to send and the last report.
import { useCallback, useEffect, useState } from "react";
import { MAX_CAPTURE, Model, sampleCapture, type Exchange, type Profile, type Report } from "@/lib/model";
import { BASE, PRESETS } from "@/lib/presets";

export type Mode = "craft" | "capture";

export interface Capture {
  name: string;
  bytes: Uint8Array;
}

const FIRST_PROFILE = "tspu-2022.toml";
const MAX_BYTES = 4_000_000;

export function usePlayground() {
  const [model, setModel] = useState<Model | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [profile, setProfile] = useState<Profile | null>(null);
  const [text, setText] = useState("");
  const [edited, setEdited] = useState(false);
  const [clock, setClock] = useState("");
  const [exchange, setExchange] = useState<Exchange>(BASE);
  const [mode, setMode] = useState<Mode>("craft");
  const [capture, setCapture] = useState<Capture | null>(null);
  const [report, setReport] = useState<Report | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [preset, setPreset] = useState<string | null>(null);

  useEffect(() => {
    Model.load()
      .then((m) => {
        const list = m.profiles();
        const first = list.find((p) => p.path === FIRST_PROFILE) ?? list[0];
        setModel(m);
        setProfiles(list);
        setProfile(first);
        setText(first.text);
      })
      .catch((e: unknown) => setLoadError(String(e)));
  }, []);

  const chooseProfile = useCallback(
    (path: string) => {
      const next = profiles.find((p) => p.path === path);
      if (!next) return;
      setProfile(next);
      setText(next.text);
      setEdited(false);
      setPreset(null);
    },
    [profiles],
  );

  const editText = useCallback((value: string) => {
    setText(value);
    setEdited(true);
  }, []);

  const run = useCallback(
    (over?: { profile: Profile; text: string; exchange: Exchange; mode: Mode; capture: Capture | null }) => {
      const s = over ?? { profile, text, exchange, mode, capture };
      if (!model || !s.profile) return;
      setError(null);
      try {
        if (s.mode === "capture") {
          if (!s.capture) throw new Error("choose a capture first");
          setReport(model.analyze(s.profile, s.text, s.capture.bytes, clock));
        } else {
          const ex = {
            ...s.exchange,
            server_bytes: Math.min(s.exchange.server_bytes, MAX_BYTES),
            client_bytes: Math.min(s.exchange.client_bytes, MAX_BYTES),
          };
          setReport(model.craft(s.profile, s.text, ex, clock));
        }
      } catch (e: unknown) {
        setError(e instanceof Error ? e.message : String(e));
      }
    },
    [model, profile, text, exchange, mode, capture, clock],
  );

  const applyPreset = useCallback(
    (id: string) => {
      const preset = PRESETS.find((p) => p.id === id);
      const next = profiles.find((p) => p.path === preset?.profile);
      if (!preset || !next) return;
      const ex = { ...BASE, ...preset.exchange };
      setProfile(next);
      setText(next.text);
      setEdited(false);
      setExchange(ex);
      setMode("craft");
      setPreset(id);
      run({ profile: next, text: next.text, exchange: ex, mode: "craft", capture });
    },
    [profiles, run, capture],
  );

  const loadCapture = useCallback((name: string, bytes: Uint8Array) => {
    if (bytes.length > MAX_CAPTURE) {
      setError("captures over 64 MB are too large for the page; use the CLI");
      return;
    }
    setCapture({ name, bytes });
  }, []);

  const loadSample = useCallback(async () => {
    const bytes = await sampleCapture();
    const sample = { name: "lab-sample.pcap", bytes };
    setCapture(sample);
    setMode("capture");
    if (profile) run({ profile, text, exchange, mode: "capture", capture: sample });
  }, [profile, text, exchange, run]);

  return {
    ready: model !== null,
    loadError,
    profiles,
    profile,
    text,
    edited,
    clock,
    exchange,
    mode,
    capture,
    report,
    error,
    chooseProfile,
    editText,
    resetText: () => profile && chooseProfile(profile.path),
    setClock,
    setExchange: (ex: Exchange) => {
      setExchange(ex);
      setPreset(null);
    },
    setMode,
    preset,
    run: () => run(),
    applyPreset,
    loadCapture,
    loadSample,
  };
}

export type Playground = ReturnType<typeof usePlayground>;
