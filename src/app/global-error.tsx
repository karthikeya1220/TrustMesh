"use client";

export default function GlobalError({
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <html lang="en" className="dark">
      <body className="flex min-h-screen items-center justify-center bg-[#070b14] px-6 font-sans text-[#e6edf7]">
        <div className="w-full max-w-md rounded-md border border-[#1d2940] bg-[#0b1120] p-6">
          <p className="font-mono text-xs uppercase tracking-wider text-[#f87171]">
            Fatal Boundary
          </p>
          <h1 className="mt-2 text-lg font-semibold">
            TRUSTMESH failed to initialize
          </h1>
          <p className="mt-2 text-sm text-[#9aa8c1]">
            Retry loading the application shell. If the issue persists, inspect
            server logs.
          </p>
          <button
            type="button"
            onClick={reset}
            className="mt-5 rounded-md bg-[#3b82f6] px-4 py-2 text-sm font-medium text-[#040914] hover:bg-[#60a5fa]"
          >
            Reload application
          </button>
        </div>
      </body>
    </html>
  );
}
