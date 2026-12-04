import type { ComponentProps } from "react"
import { Root } from "@radix-ui/react-label"
import { cn } from "@/lib/utils"

export function Label({ className, ...props }: ComponentProps<typeof Root>) {
  return <Root data-slot="label" className={cn("block font-semibold", className)} {...props} />
}
