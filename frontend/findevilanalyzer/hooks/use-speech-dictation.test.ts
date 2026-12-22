/**
 * @vitest-environment jsdom
 */
import { act, createElement, useState } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  composeDictationText,
  speechDictationErrorMessage,
  speechDictationShortcutLabel,
  speechDictationTooltip,
  SPEECH_DICTATION_PRIVACY_NOTE,
  useSpeechDictation,
  type SpeechDictationResultEvent,
  type SpeechRecognitionFactory,
  type SpeechRecognitionLike,
  type UseSpeechDictationResult,
} from "@/hooks/use-speech-dictation";

class MockRecognition implements SpeechRecognitionLike {
  continuous = false;
  interimResults = false;
  lang = "";
  onresult: ((event: SpeechDictationResultEvent) => void) | null = null;
  onerror: ((event: { error?: string }) => void) | null = null;
  onend: (() => void) | null = null;
  startCount = 0;
  abortCount = 0;

  start(): void {
    this.startCount += 1;
  }

  stop(): void {
    this.abortCount += 1;
  }

  abort(): void {
    this.abortCount += 1;
  }

  emit(
    parts: { transcript: string; isFinal: boolean }[],
    resultIndex = 0
  ): void {
    const results = parts.map((part) => ({
      isFinal: part.isFinal,
      0: { transcript: part.transcript },
      length: 1,
    }));
    this.onresult?.({ resultIndex, results });
  }

  emitError(code: string): void {
    this.onerror?.({ error: code });
  }
}

class DeniedRecognition extends MockRecognition {
  override start(): void {
    super.start();
    throw new DOMException("denied", "NotAllowedError");
  }
}

type Harness = {
  props: { disabled: boolean; shortcutsEnabled: boolean };
  texts: string[];
  created: MockRecognition[];
  api: UseSpeechDictationResult;
  value: string;
  setValue: (value: string) => void;
  rerender: () => void;
  unmount: () => void;
};

const cleanups: Array<() => void> = [];

function setup(options?: {
  initialValue?: string;
  factory?: SpeechRecognitionFactory | null;
  silenceTimeoutMs?: number;
  shortcutsEnabled?: boolean;
  disabled?: boolean;
  lang?: string;
  useBrowser?: boolean;
}): Harness {
  const props = {
    disabled: options?.disabled ?? false,
    shortcutsEnabled: options?.shortcutsEnabled ?? false,
  };
  const texts: string[] = [];
  const created: MockRecognition[] = [];
  const factory: SpeechRecognitionFactory | null | undefined = options?.useBrowser
    ? undefined
    : options && "factory" in options
      ? options.factory
      : () => {
          const recognition = new MockRecognition();
          created.push(recognition);
          return recognition;
        };

  const container = document.createElement("div");
  document.body.appendChild(container);
  const root: Root = createRoot(container);
  const latest: {
    api: UseSpeechDictationResult | null;
    value: string;
    setValue: (value: string) => void;
    rerender: () => void;
  } = {
    api: null,
    value: options?.initialValue ?? "",
    setValue: () => {},
    rerender: () => {},
  };

  function Probe() {
    const [value, setValue] = useState(options?.initialValue ?? "");
    const [, bump] = useState(0);
    latest.setValue = setValue;
    latest.rerender = () => bump((n) => n + 1);
    const api = useSpeechDictation({
      value,
      onChange: (next) => {
        texts.push(next);
        setValue(next);
      },
      disabled: props.disabled,
      shortcutsEnabled: props.shortcutsEnabled,
      silenceTimeoutMs: options?.silenceTimeoutMs,
      lang: options?.lang,
      recognitionFactory: factory,
    });
    latest.api = api;
    latest.value = value;
    return null;
  }

  act(() => {
    root.render(createElement(Probe));
  });

  const harness: Harness = {
    props,
    texts,
    created,
    get api() {
      if (!latest.api) throw new Error("dictation hook did not render");
      return latest.api;
    },
    get value() {
      return latest.value;
    },
    setValue(next: string) {
      act(() => latest.setValue(next));
    },
    rerender() {
      act(() => latest.rerender());
    },
    unmount() {
      act(() => root.unmount());
      container.remove();
    },
  };
  cleanups.push(() => {
    if (container.isConnected) harness.unmount();
  });
  return harness;
}

function key(
  name: string,
  mods: { ctrl?: boolean; meta?: boolean; shift?: boolean; alt?: boolean; repeat?: boolean } = {}
): KeyboardEvent {
  return new KeyboardEvent("keydown", {
    key: name,
    bubbles: true,
    cancelable: true,
    ctrlKey: mods.ctrl,
    metaKey: mods.meta,
    shiftKey: mods.shift,
    altKey: mods.alt,
    repeat: mods.repeat,
  });
}

afterEach(() => {
  while (cleanups.length) cleanups.pop()?.();
  Reflect.deleteProperty(window, "SpeechRecognition");
  Reflect.deleteProperty(window, "webkitSpeechRecognition");
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("composeDictationText", () => {
  it("appends speech to text the user already typed", () => {
    expect(composeDictationText("Check WS-01", " notes")).toBe("Check WS-01 notes");
    expect(composeDictationText("Hello ", "there")).toBe("Hello there");
    expect(composeDictationText("", " hello")).toBe("hello");
    expect(composeDictationText("Hello", ".")).toBe("Hello.");
    expect(composeDictationText("Hello ", ".")).toBe("Hello.");
  });
});

describe("speech dictation copy", () => {
  it("explains privacy, manual send, and unsupported browsers", () => {
    expect(speechDictationShortcutLabel("MacIntel")).toBe("⌘⇧M");
    expect(speechDictationShortcutLabel("Win32")).toBe("Ctrl+Shift+M");
    const idle = speechDictationTooltip("idle", "Ctrl+Shift+M");
    expect(idle).toContain(SPEECH_DICTATION_PRIVACY_NOTE);
    expect(idle).toContain("Send");
    expect(idle).toContain("Ctrl+Shift+M");
    expect(speechDictationTooltip("listening", "Ctrl+Shift+M")).toMatch(/Escape/);
    expect(speechDictationTooltip("unsupported", "Ctrl+Shift+M")).toMatch(
      /not available/i
    );
    expect(speechDictationErrorMessage("not-allowed")).toMatch(/denied/i);
    expect(speechDictationErrorMessage("audio-capture")).toMatch(/microphone/i);
    expect(speechDictationErrorMessage("network")).toMatch(/network/i);
  });
});

describe("useSpeechDictation", () => {
  it("stays unsupported when the browser has no SpeechRecognition", () => {
    const harness = setup({ useBrowser: true });
    expect(harness.api.support).toBe("unsupported");
    expect(harness.api.supported).toBe(false);
    act(() => harness.api.start());
    expect(harness.api.listening).toBe(false);
    expect(harness.created).toHaveLength(0);
  });

  it("uses webkitSpeechRecognition when the standard constructor is missing", () => {
    const created: MockRecognition[] = [];
    class WebkitRecognition extends MockRecognition {
      constructor() {
        super();
        created.push(this);
      }
    }
    Object.defineProperty(window, "webkitSpeechRecognition", {
      configurable: true,
      writable: true,
      value: WebkitRecognition,
    });
    const harness = setup({ useBrowser: true });
    expect(harness.api.supported).toBe(true);
    act(() => harness.api.start());
    expect(created).toHaveLength(1);
    expect(created[0].continuous).toBe(true);
    expect(created[0].interimResults).toBe(true);
  });

  it("forces unsupported when the factory is null", () => {
    const harness = setup({ factory: null });
    expect(harness.api.support).toBe("unsupported");
    act(() => harness.api.toggle());
    expect(harness.api.listening).toBe(false);
  });

  it("shows interim text live, then replaces it with the final transcript", () => {
    const harness = setup({ initialValue: "Check WS-01" });
    act(() => harness.api.start());
    const recognition = harness.created[0];
    expect(recognition.continuous).toBe(true);
    expect(recognition.interimResults).toBe(true);

    act(() => recognition.emit([{ transcript: " notes", isFinal: false }]));
    expect(harness.value).toBe("Check WS-01 notes");

    act(() =>
      recognition.emit([{ transcript: " notes", isFinal: true }], 0)
    );
    expect(harness.value).toBe("Check WS-01 notes");

    act(() =>
      recognition.emit(
        [
          { transcript: " notes", isFinal: true },
          { transcript: " please", isFinal: false },
        ],
        1
      )
    );
    expect(harness.value).toBe("Check WS-01 notes please");
    expect(harness.api.listening).toBe(true);
  });

  it("keeps a user edit and appends later speech after it", () => {
    const harness = setup({ initialValue: "Check WS-01" });
    act(() => harness.api.start());
    act(() =>
      harness.created[0].emit([{ transcript: " notes", isFinal: false }])
    );
    harness.setValue("Check WS-01 notes please");
    act(() => harness.created[0].emit([{ transcript: " next", isFinal: true }]));
    expect(harness.value).toBe("Check WS-01 notes please next");
  });

  it("stops on demand and keeps the interim text without calling fetch", () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal("fetch", fetchSpy);
    const harness = setup({ initialValue: "Hello" });
    act(() => harness.api.start());
    act(() =>
      harness.created[0].emit([{ transcript: " there", isFinal: false }])
    );
    let stopped = "";
    act(() => {
      stopped = harness.api.stop();
    });
    expect(stopped).toBe("Hello there");
    expect(harness.value).toBe("Hello there");
    expect(harness.api.listening).toBe(false);
    expect(harness.created[0].abortCount).toBe(1);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("stops after silence and does not send", () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const fetchSpy = vi.fn();
    vi.stubGlobal("fetch", fetchSpy);
    const harness = setup({
      initialValue: "Check WS-01",
      silenceTimeoutMs: 8000,
    });
    act(() => harness.api.start());
    act(() =>
      harness.created[0].emit([{ transcript: " for alice", isFinal: false }])
    );
    expect(harness.value).toBe("Check WS-01 for alice");
    act(() => {
      vi.advanceTimersByTime(7999);
    });
    expect(harness.api.listening).toBe(true);
    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(harness.api.listening).toBe(false);
    expect(harness.value).toBe("Check WS-01 for alice");
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("resets the silence timer when speech continues", () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const harness = setup({ silenceTimeoutMs: 5000 });
    act(() => harness.api.start());
    act(() => {
      vi.advanceTimersByTime(4000);
    });
    act(() => harness.created[0].emit([{ transcript: "still", isFinal: false }]));
    act(() => {
      vi.advanceTimersByTime(4000);
    });
    expect(harness.api.listening).toBe(true);
    act(() => {
      vi.advanceTimersByTime(1000);
    });
    expect(harness.api.listening).toBe(false);
    expect(harness.value).toBe("still");
  });

  it("reports permission, microphone, and network failures", () => {
    const denied = setup({
      factory: () => new DeniedRecognition(),
    });
    act(() => denied.api.start());
    expect(denied.api.listening).toBe(false);
    expect(denied.api.error?.code).toBe("not-allowed");

    const events = setup();
    const latest = () => events.created[events.created.length - 1];
    act(() => events.api.start());
    act(() => latest().emitError("audio-capture"));
    expect(events.api.listening).toBe(false);
    expect(events.api.error?.code).toBe("audio-capture");

    act(() => events.api.start());
    expect(events.api.error).toBeNull();
    expect(events.api.listening).toBe(true);
    act(() => latest().emitError("network"));
    expect(events.api.error?.code).toBe("network");
    expect(events.api.listening).toBe(false);

    act(() => events.api.start());
    act(() => latest().emitError("service-not-allowed"));
    expect(events.api.error?.code).toBe("not-allowed");
  });

  it("ignores no-speech and aborted, and stops on an unknown recognition error", () => {
    const harness = setup();
    act(() => harness.api.start());
    act(() => harness.created[0].emitError("no-speech"));
    act(() => harness.created[0].emitError("aborted"));
    expect(harness.api.listening).toBe(true);
    expect(harness.api.error).toBeNull();
    act(() => harness.created[0].emitError("language-not-supported"));
    expect(harness.api.listening).toBe(false);
    expect(harness.api.error?.code).toBe("start-failed");
  });

  it("restarts while listening and stops restarting after the user stops", () => {
    const harness = setup();
    act(() => harness.api.start());
    const recognition = harness.created[0];
    const onend = recognition.onend;
    act(() => onend?.());
    expect(recognition.startCount).toBe(2);
    act(() => harness.api.stop());
    const starts = recognition.startCount;
    act(() => onend?.());
    expect(recognition.startCount).toBe(starts);
    expect(harness.api.listening).toBe(false);
  });

  it("does not tight-loop when the browser ends recognition immediately", () => {
    const harness = setup();
    act(() => harness.api.start());
    const recognition = harness.created[0];
    const onend = recognition.onend;
    act(() => {
      for (let i = 0; i < 10; i += 1) onend?.();
    });
    expect(recognition.startCount).toBe(6);
  });

  it("ignores results after unmount", () => {
    const harness = setup({ initialValue: "Keep" });
    act(() => harness.api.start());
    const recognition = harness.created[0];
    const before = harness.texts.length;
    harness.unmount();
    expect(recognition.abortCount).toBe(1);
    expect(() =>
      recognition.emit([{ transcript: " late", isFinal: true }])
    ).not.toThrow();
    expect(harness.texts.length).toBe(before);
  });

  it("toggles from the keyboard and lets Escape stop without closing the page", () => {
    const harness = setup({ shortcutsEnabled: true, initialValue: "Draft" });
    const seen: KeyboardEvent[] = [];
    const onDocument = (event: Event) => {
      seen.push(event as KeyboardEvent);
    };
    document.addEventListener("keydown", onDocument);

    const toggle = key("m", { ctrl: true, shift: true });
    act(() => {
      document.dispatchEvent(toggle);
    });
    expect(harness.api.listening).toBe(true);
    expect(toggle.defaultPrevented).toBe(true);
    expect(seen).not.toContain(toggle);

    const escape = key("Escape");
    act(() => {
      document.dispatchEvent(escape);
    });
    expect(harness.api.listening).toBe(false);
    expect(harness.value).toBe("Draft");
    expect(escape.defaultPrevented).toBe(true);
    expect(seen).not.toContain(escape);

    const idleEscape = key("Escape");
    act(() => {
      document.dispatchEvent(idleEscape);
    });
    expect(seen).toContain(idleEscape);
    expect(idleEscape.defaultPrevented).toBe(false);

    const meta = key("m", { meta: true, shift: true });
    act(() => {
      document.dispatchEvent(meta);
    });
    expect(harness.api.listening).toBe(true);
    expect(harness.created).toHaveLength(2);

    const repeat = key("m", { ctrl: true, shift: true, repeat: true });
    act(() => {
      document.dispatchEvent(repeat);
    });
    expect(harness.api.listening).toBe(true);
    expect(harness.created).toHaveLength(2);

    document.removeEventListener("keydown", onDocument);
  });

  it("does not toggle when shortcuts are off or dictation is disabled", () => {
    const off = setup({ shortcutsEnabled: false });
    act(() => {
      document.dispatchEvent(key("m", { ctrl: true, shift: true }));
    });
    expect(off.api.listening).toBe(false);
    expect(off.created).toHaveLength(0);

    const disabled = setup({ disabled: true, shortcutsEnabled: true });
    act(() => disabled.api.start());
    act(() => {
      document.dispatchEvent(key("m", { meta: true, shift: true }));
    });
    expect(disabled.api.listening).toBe(false);
    expect(disabled.created).toHaveLength(0);
  });

  it("stops when dictation becomes disabled", () => {
    const harness = setup();
    act(() => harness.api.start());
    expect(harness.api.listening).toBe(true);
    harness.props.disabled = true;
    harness.rerender();
    expect(harness.api.listening).toBe(false);
    expect(harness.created[0].abortCount).toBe(1);
  });

  it("reports a start failure when the factory throws", () => {
    const harness = setup({
      factory: () => {
        throw new Error("no recognizer");
      },
    });
    act(() => harness.api.start());
    expect(harness.api.listening).toBe(false);
    expect(harness.api.error?.code).toBe("start-failed");
  });

  it("sets the recognition language when one is requested", () => {
    const harness = setup({ lang: "en-US" });
    act(() => harness.api.start());
    expect(harness.created[0].lang).toBe("en-US");
  });
});
