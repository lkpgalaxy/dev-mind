import type { ComponentProps } from "react"
import { cn } from "@/lib/utils"

export function Input({ className, type, ...props }: ComponentProps<"input">) {
  return (
    <input
      type={type}
      data-slot="input"
      className={cn("w-full min-w-0 rounded-sm border border-input bg-background px-3 py-2 aria-invalid:border-destructive", className)}
      {...props}
    />
  )
}
