"use client"

import * as React from "react"
import Link from "next/link"
import { usePathname } from "next/navigation"
import { LucideIcon } from "lucide-react"
import { cn } from "@/lib/utils"
import {
  SidebarGroup,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarMenuSub,
  SidebarMenuSubButton,
  SidebarMenuSubItem,
  useSidebar,
} from "@/components/ui/sidebar"
import {
  Collapsible,
  CollapsibleContent,
} from "@/components/ui/collapsible"

interface NavItem {
  title: string
  url: string
  icon: LucideIcon
  isActive?: boolean
  items?: {
    title: string
    url: string
  }[]
}

interface NavMainProps {
  items: NavItem[]
  isExpanded: boolean
}

export function NavMain({ items, isExpanded }: NavMainProps) {
  const pathname = usePathname()
  const [openGroup, setOpenGroup] = React.useState<string | null>(null)
  const { state } = useSidebar()

  return (
    <SidebarGroup>
      <SidebarMenu>
        {items.map((item) => (
          <SidebarMenuItem key={item.title}>
            {item.items?.length ? (
              <Collapsible
                open={openGroup === item.title}
                onOpenChange={(open) => setOpenGroup(open ? item.title : null)}
              >
                <SidebarMenuButton
                  asChild
                  isActive={pathname === item.url}
                  tooltip={state === "collapsed" ? item.title : undefined}
                >
                  <Link
                    href={item.url}
                    onClick={(e) => {
                      if (isExpanded) {
                        e.preventDefault()
                        setOpenGroup(openGroup === item.title ? null : item.title)
                      }
                    }}
                  >
                    <item.icon className={cn("size-[1.15rem]", isExpanded && "mr-3")} />
                    {isExpanded && <span>{item.title}</span>}
                  </Link>
                </SidebarMenuButton>
                {isExpanded && (
                  <CollapsibleContent>
                    <SidebarMenuSub>
                      {item.items.map((subItem) => (
                        <SidebarMenuSubItem key={subItem.title}>
                          <SidebarMenuSubButton asChild isActive={pathname === subItem.url}>
                            <Link href={subItem.url}>{subItem.title}</Link>
                          </SidebarMenuSubButton>
                        </SidebarMenuSubItem>
                      ))}
                    </SidebarMenuSub>
                  </CollapsibleContent>
                )}
              </Collapsible>
            ) : (
              <SidebarMenuButton
                asChild
                isActive={pathname === item.url}
                tooltip={state === "collapsed" ? item.title : undefined}
              >
                <Link href={item.url}>
                  <item.icon className={cn("size-[1.15rem]", isExpanded && "mr-3")} />
                  {isExpanded && <span>{item.title}</span>}
                </Link>
              </SidebarMenuButton>
            )}
          </SidebarMenuItem>
        ))}
      </SidebarMenu>
    </SidebarGroup>
  )
}
