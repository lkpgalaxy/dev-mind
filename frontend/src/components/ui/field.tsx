import type { ComponentProps } from "react"
import { cn } from "@/lib/utils"

export function Field({ className, ...props }: ComponentProps<"div">) {
  return <div role="group" data-slot="field" className={cn("flex w-full flex-col", className)} {...props} />
}

export function FieldDescription({ className, ...props }: ComponentProps<"p">) {
  return <p data-slot="field-description" className={cn("mt-1 text-sm text-muted-foreground", className)} {...props} />
}

export function FieldError({ className, ...props }: ComponentProps<"p">) {
  return <p data-slot="field-error" className={cn("mt-1 text-sm text-destructive", className)} {...props} />
}
