import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"

export type DashboardProps = {
  email: string | null
  csrf_token: string
  error: string | null
}

export function Dashboard({ email, csrf_token, error }: DashboardProps) {
  return (
    <main className="dashboard-page">
      <h1>{email ? "Dashboard" : "Sign out"}</h1>
      {email && (
        <Card>
          <CardContent>
            <dl>
              <dt className="text-sm font-semibold text-muted-foreground">Registered email</dt>
              <dd className="mt-1 font-semibold break-all">{email}</dd>
            </dl>
          </CardContent>
        </Card>
      )}
      {error && <p className="auth-notice text-destructive" role="alert">{error}</p>}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <a href="/">Home</a>
        <form method="post" action="/sign-out">
          <input type="hidden" name="csrf_token" value={csrf_token} />
          <Button type="submit">Sign out</Button>
        </form>
      </div>
    </main>
  )
}
