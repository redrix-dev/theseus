export function PathfinderMark({ className }: { className?: string }) {
  return <svg className={className} width="28" height="28" viewBox="0 0 28 28" aria-hidden="true">
    <path d="M21 22 14 26 3.6 20V8L14 2l10.4 6v10" fill="none" stroke="currentColor"
      strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
    <path d="M14 8.5 19 11.4v5.2L14 19.5l-5-2.9v-5.2Z" fill="currentColor" />
    <circle cx="24.4" cy="21.5" r="1.2" fill="currentColor" />
  </svg>;
}
