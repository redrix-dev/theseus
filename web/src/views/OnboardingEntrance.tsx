import { Button } from "@/components/ui/button";
import { useEffect, useRef, useState } from "react";
import { PathfinderMark } from "../BrandMark";

const idleVideo = new URL("../assets/idle-b.mp4", import.meta.url).href;
const idlePoster = new URL("../assets/idle-b.jpg", import.meta.url).href;
const reducedMotion = "(prefers-reduced-motion: reduce)";

export function OnboardingEntrance({ resume, onEnter }: { resume: boolean; onEnter: () => void }) {
  const video = useRef<HTMLVideoElement>(null);
  const [motionAllowed, setMotionAllowed] = useState(() => !window.matchMedia(reducedMotion).matches);
  const [playing, setPlaying] = useState(false);
  const [videoFailed, setVideoFailed] = useState(false);

  useEffect(() => {
    const preference = window.matchMedia(reducedMotion);
    function onPreferenceChange(event: MediaQueryListEvent) {
      setMotionAllowed(!event.matches);
      if (event.matches) setPlaying(false);
    }
    preference.addEventListener("change", onPreferenceChange);
    return () => preference.removeEventListener("change", onPreferenceChange);
  }, []);

  useEffect(() => {
    function onKey(event: KeyboardEvent) {
      if (event.code !== "Space" || event.repeat || event.altKey || event.ctrlKey || event.metaKey ||
        (event.target instanceof Element && event.target.closest("button"))) return;
      event.preventDefault();
      onEnter();
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onEnter]);

  const showVideo = motionAllowed && !videoFailed;
  return <main className="arrival" onClick={onEnter}>
    <div className="arrival-art" aria-hidden="true">
      <img src={idlePoster} alt="" width="1440" height="810" />
      {showVideo && <video ref={video} src={idleVideo} poster={idlePoster} autoPlay loop muted playsInline
        onPlay={() => setPlaying(true)} onPause={() => setPlaying(false)} onError={() => setVideoFailed(true)} />}
    </div>
    <div className="arrival-lockup">
      <PathfinderMark />
      <h1>THESEUS</h1>
      <Button variant="plain" type="button" className="arrival-enter" onClick={event => { event.stopPropagation(); onEnter(); }}>
        {resume ? "Resume" : "Begin setup"}
        <svg aria-hidden="true" width="16" height="16" viewBox="0 0 16 16" fill="none">
          <path d="M3.5 8h8.5m-3.5-3.5L12 8l-3.5 3.5" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      </Button>
      <small>Press <kbd>Space</kbd> to {resume ? "resume" : "begin"}</small>
    </div>
    {showVideo && <Button variant="plain" type="button" className="arrival-motion" onClick={event => {
      event.stopPropagation();
      const media = video.current;
      if (!media) return;
      if (media.paused) void media.play().catch(() => setPlaying(false));
      else media.pause();
    }}>{playing ? "Pause motion" : "Play motion"}</Button>}
  </main>;
}
