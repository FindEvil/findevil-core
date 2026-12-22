"use client";

import { useCallback, useEffect, useRef, useState } from "react";

/**
 * Browser speech-to-text for text fields.
 *
 * Audio is handled only by the Web Speech API (SpeechRecognition). This hook
 * never uploads audio and never sends a message. Callers decide when to send.
 */

/** Stop after this long with no new recognition result. */
export const DEFAULT_SPEECH_SILENCE_MS = 8000;

export const SPEECH_DICTATION_PRIVACY_NOTE =
  "In Chrome and Edge, speech is processed by the browser vendor cloud service. Audio is not sent to this app.";

export type SpeechDictationErrorCode =
  | "not-allowed"
  | "audio-capture"
  | "network"
  | "start-failed";

export type SpeechDictationError = {
  code: SpeechDictationErrorCode;
  message: string;
};

export type SpeechDictationSupport = "pending" | "supported" | "unsupported";

export type SpeechDictationAlternative = {
  transcript?: string;
};

export type SpeechDictationResult = {
  isFinal: boolean;
  0?: SpeechDictationAlternative;
};

export type SpeechDictationResultEvent = {
  resultIndex: number;
  results: {
    length: number;
    [index: number]: SpeechDictationResult;
  };
};

export type SpeechRecognitionLike = {
  continuous: boolean;
  interimResults: boolean;
  lang: string;
  onresult: ((event: SpeechDictationResultEvent) => void) | null;
  onerror: ((event: { error?: string }) => void) | null;
  onend: (() => void) | null;
  start: () => void;
  stop: () => void;
  abort: () => void;
};

export type SpeechRecognitionConstructor = new () => SpeechRecognitionLike;

export type SpeechRecognitionFactory = () => SpeechRecognitionLike;

type ShortcutEvent = {
  key: string;
  ctrlKey?: boolean;
  metaKey?: boolean;
  altKey?: boolean;
  shiftKey?: boolean;
  repeat?: boolean;
};

export type UseSpeechDictationOptions = {
  /** Current field value. Dictation is appended to this text. */
  value: string;
  /** Updates the field. Never sends. */
  onChange: (value: string) => void;
  /** When true, dictation cannot start and an active session stops. */
  disabled?: boolean;
  /** Listen for the toggle shortcut and Escape. */
  shortcutsEnabled?: boolean;
  silenceTimeoutMs?: number;
  /** BCP 47 tag. Omit to let the browser choose. */
  lang?: string;
  /**
   * Test seam. Undefined uses the browser constructor.
   * Null forces the unsupported state.
   */
  recognitionFactory?: SpeechRecognitionFactory | null;
};

export type UseSpeechDictationResult = {
  support: SpeechDictationSupport;
  supported: boolean;
  listening: boolean;
  error: SpeechDictationError | null;
  /** Starts dictation. No-op when unsupported, disabled, or already listening. */
  start: () => void;
  /**
   * Stops dictation and returns the text that should stay in the field,
   * including any in-progress interim transcript. Does not send.
   */
  stop: () => string;
  toggle: () => void;
};

export function speechDictationErrorMessage(
  code: SpeechDictationErrorCode
): string {
  switch (code) {
    case "not-allowed":
      return "Microphone access was denied. Allow the microphone for this site, then try again.";
    case "audio-capture":
      return "No microphone was found. Connect a microphone and try again.";
    case "network":
      return "Speech recognition needs a network connection. Check the connection and try again.";
    case "start-failed":
      return "Speech recognition could not start. Try again.";
  }
}

export function speechDictationShortcutLabel(platform: string): string {
  return /Mac|iPhone|iPad|iPod/i.test(platform) ? "⌘⇧M" : "Ctrl+Shift+M";
}

export function speechDictationTooltip(
  state: "idle" | "listening" | "unsupported",
  shortcutLabel: string
): string {
  if (state === "unsupported") {
    return "Speech dictation is not available in this browser.";
  }
  if (state === "listening") {
    return "Stop dictating (Escape). Edit the text, then press Send.";
  }
  return `Dictate (${shortcutLabel}). Text lands in the box for you to edit, then Send. ${SPEECH_DICTATION_PRIVACY_NOTE}`;
}

export function isSpeechDictationToggleShortcut(event: ShortcutEvent): boolean {
  if (event.altKey || event.repeat) return false;
  return (
    Boolean(event.ctrlKey || event.metaKey) &&
    Boolean(event.shiftKey) &&
    event.key.toLowerCase() === "m"
  );
}

export function isSpeechDictationStopShortcut(event: ShortcutEvent): boolean {
  return (
    event.key === "Escape" &&
    !event.ctrlKey &&
    !event.metaKey &&
    !event.altKey &&
    !event.shiftKey
  );
}

/** Join already-typed text with a recognition transcript. */
export function composeDictationText(base: string, spoken: string): string {
  if (!spoken) return base;
  if (!base) return spoken.replace(/^\s+/, "");
  const speech = spoken.replace(/^\s+/, "");
  if (!speech) return base;
  if (/^[,.;:!?)]/.test(speech)) {
    return `${base.replace(/\s+$/, "")}${speech}`;
  }
  if (/\s$/.test(base)) return `${base}${speech}`;
  return `${base} ${speech}`;
}

export function readSpeechRecognitionConstructor(
  scope: unknown
): SpeechRecognitionConstructor | null {
  if (!scope || (typeof scope !== "object" && typeof scope !== "function")) {
    return null;
  }
  const candidate = scope as {
    SpeechRecognition?: SpeechRecognitionConstructor;
    webkitSpeechRecognition?: SpeechRecognitionConstructor;
  };
  return candidate.SpeechRecognition ?? candidate.webkitSpeechRecognition ?? null;
}

function mapBrowserError(code: string | undefined): SpeechDictationErrorCode | null {
  switch (code) {
    case "not-allowed":
    case "service-not-allowed":
      return "not-allowed";
    case "audio-capture":
      return "audio-capture";
    case "network":
      return "network";
    case "aborted":
    case "no-speech":
      return null;
    default:
      return "start-failed";
  }
}

type EngineDeps = {
  getOptions: () => UseSpeechDictationOptions;
  onListening: (listening: boolean) => void;
  onError: (error: SpeechDictationError | null) => void;
  onText: (value: string) => void;
  isDisposed: () => boolean;
};

class SpeechDictationEngine {
  private recognition: SpeechRecognitionLike | null = null;
  private open = false;
  private base = "";
  private finals = "";
  private interim = "";
  private emitted = "";
  private silenceTimer: ReturnType<typeof setTimeout> | null = null;
  private inStart = false;
  /** onend calls since the last result. Caps restart loops when the browser ends immediately. */
  private quietEnds = 0;
  private endedDuringStart = false;

  constructor(private readonly deps: EngineDeps) {}

  start(): void {
    if (this.deps.isDisposed() || this.open) return;
    const options = this.deps.getOptions();
    if (options.disabled) return;

    let recognition: SpeechRecognitionLike | null;
    try {
      recognition = this.createRecognition();
    } catch {
      this.fail("start-failed");
      return;
    }
    if (!recognition) return;

    this.recognition = recognition;
    this.base = options.value;
    this.finals = "";
    this.interim = "";
    this.emitted = options.value;
    this.quietEnds = 0;
    this.endedDuringStart = false;
    this.open = true;
    this.deps.onError(null);

    recognition.continuous = true;
    recognition.interimResults = true;
    if (options.lang) recognition.lang = options.lang;
    recognition.onresult = (event) => this.handleResult(event);
    recognition.onerror = (event) => this.handleError(event);
    recognition.onend = () => this.handleEnd();

    try {
      this.inStart = true;
      recognition.start();
    } catch (err) {
      this.failFromException(err);
      return;
    } finally {
      this.inStart = false;
    }

    if (!this.open || this.deps.isDisposed()) return;
    this.deps.onListening(true);
    this.armSilence();
    if (this.endedDuringStart) {
      this.endedDuringStart = false;
      this.handleEnd();
    }
  }

  stop(): string {
    const options = this.deps.getOptions();
    if (!this.open) return options.value;
    const text = composeDictationText(this.base, this.finals + this.interim);
    this.base = text;
    this.finals = "";
    this.interim = "";
    this.emitted = text;
    this.open = false;
    this.clearSilence();
    this.dropRecognition(true);
    if (!this.deps.isDisposed()) {
      this.deps.onListening(false);
      if (text !== options.value) this.deps.onText(text);
    }
    return text;
  }

  toggle(): void {
    if (this.open) this.stop();
    else this.start();
  }

  dispose(): void {
    this.open = false;
    this.clearSilence();
    this.dropRecognition(true);
  }

  noteExternalValue(value: string): void {
    if (!this.open || value === this.emitted) return;
    this.base = value;
    this.finals = "";
    this.interim = "";
    this.emitted = value;
  }

  handleKeyDown(event: KeyboardEvent): void {
    if (this.deps.isDisposed() || event.repeat) return;
    const options = this.deps.getOptions();
    if (!options.shortcutsEnabled || options.disabled) return;
    if (isSpeechDictationStopShortcut(event) && this.open) {
      event.preventDefault();
      event.stopPropagation();
      this.stop();
      return;
    }
    if (isSpeechDictationToggleShortcut(event)) {
      event.preventDefault();
      event.stopPropagation();
      this.toggle();
    }
  }

  private createRecognition(): SpeechRecognitionLike | null {
    const factory = this.deps.getOptions().recognitionFactory;
    if (factory === null) return null;
    if (factory) return factory();
    if (typeof window === "undefined") return null;
    const Ctor = readSpeechRecognitionConstructor(window);
    if (!Ctor) return null;
    return new Ctor();
  }

  private handleResult(event: SpeechDictationResultEvent): void {
    if (!this.open || this.deps.isDisposed()) return;
    this.quietEnds = 0;
    const start = Math.max(0, event.resultIndex || 0);
    let interim = "";
    for (let i = start; i < event.results.length; i += 1) {
      const result = event.results[i];
      const transcript = result?.[0]?.transcript ?? "";
      if (!transcript) continue;
      if (result.isFinal) this.finals += transcript;
      else interim += transcript;
    }
    this.interim = interim;
    this.publishText();
    this.armSilence();
  }

  private handleError(event: { error?: string }): void {
    if (!this.open || this.deps.isDisposed()) return;
    const mapped = mapBrowserError(event.error);
    if (!mapped) return;
    this.fail(mapped);
  }

  private handleEnd(): void {
    if (this.deps.isDisposed() || !this.open) return;
    if (this.inStart) {
      this.endedDuringStart = true;
      return;
    }
    this.quietEnds += 1;
    if (this.quietEnds > 5) return;
    const recognition = this.recognition;
    if (!recognition) return;
    try {
      this.inStart = true;
      this.endedDuringStart = false;
      recognition.start();
    } catch (err) {
      this.failFromException(err);
    } finally {
      this.inStart = false;
    }
    if (this.endedDuringStart && this.open && !this.deps.isDisposed()) {
      this.endedDuringStart = false;
      this.handleEnd();
    }
  }

  private publishText(): void {
    const next = composeDictationText(this.base, this.finals + this.interim);
    if (next === this.emitted || this.deps.isDisposed()) return;
    this.emitted = next;
    this.deps.onText(next);
  }

  private armSilence(): void {
    this.clearSilence();
    const ms =
      this.deps.getOptions().silenceTimeoutMs ?? DEFAULT_SPEECH_SILENCE_MS;
    this.silenceTimer = setTimeout(() => {
      if (!this.open || this.deps.isDisposed()) return;
      this.stop();
    }, ms);
  }

  private clearSilence(): void {
    if (this.silenceTimer == null) return;
    clearTimeout(this.silenceTimer);
    this.silenceTimer = null;
  }

  private fail(code: SpeechDictationErrorCode): void {
    this.open = false;
    this.clearSilence();
    this.dropRecognition(true);
    if (this.deps.isDisposed()) return;
    this.deps.onError({
      code,
      message: speechDictationErrorMessage(code),
    });
    this.deps.onListening(false);
  }

  private failFromException(err: unknown): void {
    const name =
      err instanceof DOMException
        ? err.name
        : err instanceof Error
          ? err.name
          : "";
    if (name === "NotAllowedError" || name === "SecurityError") {
      this.fail("not-allowed");
      return;
    }
    if (name === "NotFoundError") {
      this.fail("audio-capture");
      return;
    }
    this.fail("start-failed");
  }

  private dropRecognition(abort: boolean): void {
    const recognition = this.recognition;
    this.recognition = null;
    if (!recognition) return;
    recognition.onresult = null;
    recognition.onerror = null;
    recognition.onend = null;
    if (!abort) return;
    try {
      recognition.abort();
    } catch {
      /* Already stopped. */
    }
  }
}

function detectSupport(
  factory: SpeechRecognitionFactory | null | undefined
): Exclude<SpeechDictationSupport, "pending"> {
  if (factory === null) return "unsupported";
  if (factory) return "supported";
  if (typeof window === "undefined") return "unsupported";
  return readSpeechRecognitionConstructor(window) ? "supported" : "unsupported";
}

export function useSpeechDictation(
  options: UseSpeechDictationOptions
): UseSpeechDictationResult {
  const optionsRef = useRef(options);
  optionsRef.current = options;

  const [support, setSupport] = useState<SpeechDictationSupport>("pending");
  const [listening, setListening] = useState(false);
  const [error, setError] = useState<SpeechDictationError | null>(null);
  const disposedRef = useRef(false);

  const engineRef = useRef<SpeechDictationEngine | null>(null);
  if (engineRef.current == null) {
    engineRef.current = new SpeechDictationEngine({
      getOptions: () => optionsRef.current,
      isDisposed: () => disposedRef.current,
      onListening: (next) => {
        if (!disposedRef.current) setListening(next);
      },
      onError: (next) => {
        if (!disposedRef.current) setError(next);
      },
      onText: (next) => {
        if (!disposedRef.current) optionsRef.current.onChange(next);
      },
    });
  }

  useEffect(() => {
    disposedRef.current = false;
    const engine = engineRef.current;
    return () => {
      disposedRef.current = true;
      engine?.dispose();
    };
  }, []);

  useEffect(() => {
    setSupport(detectSupport(options.recognitionFactory));
  }, [options.recognitionFactory]);

  useEffect(() => {
    engineRef.current?.noteExternalValue(options.value);
  }, [options.value]);

  useEffect(() => {
    if (!options.disabled) return;
    engineRef.current?.stop();
  }, [options.disabled]);

  useEffect(() => {
    if (!options.shortcutsEnabled || support !== "supported") return;
    const onKey = (event: KeyboardEvent) => {
      engineRef.current?.handleKeyDown(event);
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [options.shortcutsEnabled, support]);

  const start = useCallback(() => {
    engineRef.current?.start();
  }, []);
  const stop = useCallback(
    () => engineRef.current?.stop() ?? optionsRef.current.value,
    []
  );
  const toggle = useCallback(() => {
    engineRef.current?.toggle();
  }, []);

  return {
    support,
    supported: support === "supported",
    listening,
    error,
    start,
    stop,
    toggle,
  };
}
