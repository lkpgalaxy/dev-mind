import { useLayoutEffect, useRef } from "react"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"

type FieldMetadata = {
  name: "email" | "password"
  label: string
  autocomplete: string
  type: "text" | "password"
  inputmode: "email" | null
  hint: string | null
}

export type AuthFormProps = {
  form: {
    title: string
    action: string
    submit: string
    fields: FieldMetadata[]
    link_url: string
    link_label: string
    additional_links: [url: string, label: string][]
  }
  email: string
  errors: Partial<Record<FieldMetadata["name"], string>>
  error: string | null
  status: string | null
  csrf_token: string
  signed_in: boolean
}

function AuthField({ field, email, error }: { field: FieldMetadata; email: string; error?: string }) {
  const { name, label, type, inputmode, autocomplete, hint } = field
  const hintId = `${name}-hint`
  const errorId = `${name}-error`
  const descriptions = [hint && hintId, error && errorId].filter(Boolean).join(" ")

  return (
    <Field>
      <Label htmlFor={name}>{label}</Label>
      <Input
        id={name}
        name={name}
        type={type}
        inputMode={inputmode ?? undefined}
        autoComplete={autocomplete}
        defaultValue={name === "email" ? email : undefined}
        aria-invalid={error ? true : undefined}
        aria-describedby={descriptions || undefined}
        required
      />
      {hint && <FieldDescription id={hintId}>{hint}</FieldDescription>}
      {error && <FieldError id={errorId}>{error}</FieldError>}
    </Field>
  )
}

export function AuthForm({
  form, email, errors, error, status, csrf_token, signed_in, signIn = false,
}: AuthFormProps & { signIn?: boolean }) {
  const errorSummary = useRef<HTMLDivElement>(null)
  const invalidFields = form.fields.filter(({ name }) => errors[name])

  useLayoutEffect(() => {
    errorSummary.current?.focus()
  }, [])

  return (
    <main className={signIn ? "auth-page sign-in" : "auth-page"}>
      <h1>{form.title}</h1>
      {status && <p className="auth-notice" role="status">{status}</p>}
      {error && <p className="auth-notice text-destructive" role="alert">{error}</p>}
      {invalidFields.length > 0 && (
        <div ref={errorSummary} className="auth-notice text-destructive" role="alert" tabIndex={-1}>
          <p className="font-semibold">Review the highlighted fields.</p>
          <ul className="list-disc pl-5">
            {invalidFields.map(({ name, label }) => (
              <li key={name}><a href={`#${name}`}>{label}</a> {errors[name]}</li>
            ))}
          </ul>
        </div>
      )}
      <form method="post" action={form.action} noValidate>
        <input type="hidden" name="csrf_token" value={csrf_token} />
        {form.fields.map((field) => (
          <AuthField key={field.name} field={field} email={email} error={errors[field.name]} />
        ))}
        <Button type="submit" className="auth-submit">{form.submit}</Button>
      </form>
      <nav className="auth-links" aria-label="Account navigation">
        <a href={form.link_url}>{form.link_label}</a>
        {form.additional_links.map(([url, label]) => <a key={url} href={url}>{label}</a>)}
        {signed_in && <a href="/dashboard">Dashboard</a>}
      </nav>
    </main>
  )
}
