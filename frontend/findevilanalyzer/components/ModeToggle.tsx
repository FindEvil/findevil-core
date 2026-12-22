"use client"

import * as React from "react"
import { MoonIcon, SunIcon } from "@radix-ui/react-icons"
import { useTheme } from "./ThemeContext"
import { Button } from "@/components/ui/button"

export function ModeToggle() {
  const { setMode, resolvedDark } = useTheme()

  const toggleMode = () => {
    setMode(resolvedDark ? "light" : "dark")
  }

  return (
    <Button
      variant="ghost"
      size="icon"
      onClick={toggleMode}
      className="h-6 w-6 p-0"
    >
      <SunIcon className="h-4 w-4 rotate-0 scale-100 transition-all dark:-rotate-90 dark:scale-0" />
      <MoonIcon className="absolute h-4 w-4 rotate-90 scale-0 transition-all dark:rotate-0 dark:scale-100" />
      <span className="sr-only">Toggle light/dark</span>
    </Button>
  )
}
