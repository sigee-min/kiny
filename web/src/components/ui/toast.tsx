import { Toast } from "@base-ui/react/toast"
import { cn } from "cn"

import { XIcon } from "@/components/icons"
import { t } from "@/lib/i18n"

type Data = { href?: string; bad?: boolean }
const manager = Toast.createToastManager<Data>()

function toast(title: string, data: Data = {}) {
  manager.add({ title, data, timeout: data.href ? 12000 : data.bad ? 8000 : 3500, priority: data.bad ? "high" : "low" })
}

function Toasts() {
  const { toasts } = Toast.useToastManager<Data>()
  return toasts.map((x) => (
    <Toast.Root
      key={x.id}
      toast={x}
      data-slot="toast"
      className="flex items-center gap-2 rounded-lg border bg-popover py-2 pr-1.5 pl-3 text-sm text-popover-foreground shadow-lg transition-[opacity,transform] duration-200 ease-out data-ending-style:opacity-0 data-limited:hidden data-starting-style:-translate-y-2 data-starting-style:opacity-0"
    >
      <span className={cn("size-1.5 shrink-0 rounded-full", x.data?.bad ? "bg-destructive" : x.data?.href ? "bg-brand-dot" : "bg-primary")} />
      <Toast.Title className="min-w-0 flex-1 font-normal" render={<p />} />
      {x.data?.href && (
        <a href={x.data.href} onClick={() => manager.close(x.id)} className="rounded px-1.5 font-medium text-primary hover:underline">
          {t("View")}
        </a>
      )}
      <Toast.Close aria-label={t("Close")} className="grid size-6 place-items-center rounded text-muted-foreground hover:bg-muted hover:text-foreground">
        <XIcon className="size-3.5" />
      </Toast.Close>
    </Toast.Root>
  ))
}

function Toaster({ children }: { children: React.ReactNode }) {
  return (
    <Toast.Provider toastManager={manager} limit={3}>
      {children}
      <Toast.Portal>
        <Toast.Viewport className="fixed inset-x-4 top-2 z-60 flex flex-col gap-2 outline-none sm:right-auto sm:left-1/2 sm:w-96 sm:-translate-x-1/2">
          <Toasts />
        </Toast.Viewport>
      </Toast.Portal>
    </Toast.Provider>
  )
}

export { Toaster, toast }
