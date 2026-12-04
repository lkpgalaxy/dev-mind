import { AuthForm, type AuthFormProps } from "@/pages/auth-form"

export function SignIn(props: AuthFormProps) {
  return <AuthForm {...props} signIn />
}
