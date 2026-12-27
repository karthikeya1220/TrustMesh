import Link from "next/link";
import { TrustMeshMark } from "@/components/brand/trustmesh-mark";
import { Button } from "@/components/ui/button";

export default function NotFound() {
  return (
    <main className="flex min-h-screen flex-col items-center justify-center bg-background px-6 py-16">
      <div className="w-full max-w-md rounded-md border border-border bg-surface p-8 text-center">
        <div className="mb-6 flex justify-center">
          <TrustMeshMark />
        </div>
        <p className="font-mono text-xs font-medium uppercase tracking-[0.16em] text-primary-hover">
          404 / Route Not Found
        </p>
        <h1 className="mt-2 text-xl font-semibold text-foreground">
          Resource does not exist
        </h1>
        <p className="mt-2 text-sm leading-relaxed text-muted-foreground">
          The requested path is not part of the TRUSTMESH console. Verify the
          URL or return to an authorized route.
        </p>
        <div className="mt-6 flex items-center justify-center gap-3">
          <Button asChild size="sm">
            <Link href="/dashboard">Open console</Link>
          </Button>
          <Button asChild variant="secondary" size="sm">
            <Link href="/">Landing page</Link>
          </Button>
        </div>
      </div>
    </main>
  );
}
