import "vite/modulepreload-polyfill"
import { createRoot } from "react-dom/client"
import type { AuthFormProps } from "@/pages/auth-form"
import { Dashboard, type DashboardProps } from "@/pages/dashboard"
import { SignIn } from "@/pages/sign-in"
import { SignUp } from "@/pages/sign-up"
import { Welcome, type WelcomeProps } from "@/pages/welcome"
import "./style.css"

type Bootstrap =
  | { page: "welcome"; props: WelcomeProps }
  | { page: "sign-in" | "sign-up"; props: AuthFormProps }
  | { page: "dashboard"; props: DashboardProps }

const root = document.getElementById("root")
const data = document.getElementById("dev-mind-bootstrap")?.textContent

if (root && data) {
  const bootstrap: Bootstrap = JSON.parse(data)
  const view = createRoot(root)

  switch (bootstrap.page) {
    case "welcome":
      view.render(<Welcome {...bootstrap.props} />)
      break
    case "sign-in":
      view.render(<SignIn {...bootstrap.props} />)
      break
    case "sign-up":
      view.render(<SignUp {...bootstrap.props} />)
      break
    case "dashboard":
      view.render(<Dashboard {...bootstrap.props} />)
      break
  }
}
