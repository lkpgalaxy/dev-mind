import { Button } from "@/components/ui/button"

export type WelcomeProps = { signed_in: boolean }

export function Welcome({ signed_in }: WelcomeProps) {
  return (
    <main className="welcome-page">
      <div className="welcome-content">
        <h1>Dev Mind</h1>
        <p>
          Send a message through the <a href="/docs">chat API</a> and get a response from a local model powered by Ollama.
        </p>
        <nav className="flex flex-wrap gap-3" aria-label="Account navigation">
          {signed_in ? (
            <Button asChild><a href="/dashboard">Dashboard</a></Button>
          ) : (
            <>
              <Button asChild><a href="/sign-in">Sign in</a></Button>
              <Button asChild variant="outline"><a href="/sign-up">Create account</a></Button>
            </>
          )}
        </nav>
      </div>
    </main>
  )
}
