"use client"

import { useCallback, useState, type ComponentProps } from "react"
import { LayoutGridIcon, ShieldIcon, WaypointsIcon } from "lucide-react"
import { useTranslation } from "react-i18next"

import { SidebarToggleButton } from "@/components/layout/sidebar-toggle-button"
import { MobileMenuControls } from "@/components/layout/top-bar-controls"
import { NavMain } from "@/components/nav-main"
import { Sidebar, SidebarContent, SidebarFooter } from "@/components/ui/sidebar"
import { useSidebar } from "@/components/ui/sidebar-context"

export function AppSidebar(props: ComponentProps<typeof Sidebar>) {
  const { isMobile, state, toggleSidebar } = useSidebar()
  const { t } = useTranslation()
  const collapsed = !isMobile && state === "collapsed"
  const [canScroll, setCanScroll] = useState(false)

  const trackScroll = useCallback((element: HTMLDivElement | null) => {
    if (!element) return
    const update = () =>
      setCanScroll(
        element.scrollTop + element.clientHeight < element.scrollHeight - 1
      )
    const resize = new ResizeObserver(update)
    resize.observe(element)
    for (const child of element.children) resize.observe(child)
    element.addEventListener("scroll", update, { passive: true })
    update()
    return () => {
      resize.disconnect()
      element.removeEventListener("scroll", update)
    }
  }, [])

  const data = {
    navMain: [
      {
        title: t("nav.groups.general"),
        url: "#",
        icon: LayoutGridIcon,
        items: [
          {
            title: t("nav.items.systemMonitor"),
            url: "/",
          },
          {
            title: t("nav.items.settings"),
            url: "/general",
          },
        ],
      },
      {
        title: t("nav.groups.internet"),
        url: "#",
        icon: WaypointsIcon,
        items: [
          {
            title: t("nav.items.routesAndTunnels"),
            url: "/transports",
            // Редакторы остались по прежним адресам, и без этого пункт меню
            // гас, как только человек открывал маршрут или туннель.
            aliases: ["/outbounds"],
          },
          {
            title: "nfqws2",
            url: "/nfqws",
          },
          {
            title: t("nav.items.connections"),
            url: "/connections",
          },
          {
            title: t("nav.items.dnsServers"),
            url: "/dns-servers",
          },
        ],
      },
      {
        title: t("nav.groups.networkRules"),
        url: "#",
        icon: ShieldIcon,
        items: [
          {
            title: t("nav.items.catalog"),
            url: "/catalog",
          },
          {
            title: t("nav.items.lists"),
            url: "/lists",
          },
          {
            title: t("nav.items.rules"),
            url: "/rules",
            aliases: ["/routing-rules", "/dns-rules"],
          },
          {
            title: t("deviceVpn.title"),
            url: "/device-vpn",
          },
        ],
      },
    ],
  }

  return (
    <Sidebar className="keen-app-sidebar z-40" collapsible="icon" {...props}>
      {/* Логотип на десктопе живёт в шапке, а не над колонкой меню: в
          KeeneticOS шапка идёт во всю ширину окна, логотип стоит в ней слева
          на x=32, а меню начинается уже под шапкой. */}
      {/* No horizontal padding: in KeeneticOS the selected row runs from the
          screen edge all the way to the hairline, and any padding here leaves
          it floating in the middle of the column. */}
      <SidebarContent
        className="keen-sidebar-divider px-0 py-0"
        ref={isMobile ? trackScroll : undefined}
      >
        <NavMain items={data.navMain} />
      </SidebarContent>
      {/* The footer is the button: padding here would leave a pale margin
          around the hover fill instead of letting it reach the edges. */}
      {isMobile ? (
        // Высоту не фиксируем: строки с подписями занимают четыре ряда, а не
        // один ряд иконок.
        <SidebarFooter
          className={
            "keen-sidebar-toggle relative max-h-[50dvh] shrink-0 overflow-y-auto border-t border-sidebar-border bg-sidebar p-0 pt-2" +
            (canScroll
              ? " shadow-[0_-5px_12px_-5px_rgb(0_0_0/0.14)] dark:shadow-[0_-5px_12px_-5px_rgb(0_0_0/0.45)]"
              : "")
          }
        >
          <MobileMenuControls />
        </SidebarFooter>
      ) : (
        <SidebarFooter className="keen-sidebar-toggle h-16 shrink-0 bg-sidebar p-0">
          <SidebarToggleButton
            expanded={!collapsed}
            label={collapsed ? t("brand.showMenu") : t("brand.hideMenu")}
            onClick={toggleSidebar}
          />
        </SidebarFooter>
      )}
    </Sidebar>
  )
}
