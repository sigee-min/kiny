import { CSPProvider } from '@base-ui/react/csp-provider'
import { createRoot } from 'react-dom/client'
import { Toaster } from '@/components/ui/toast'
import { TooltipProvider } from '@/components/ui/tooltip'
import { start } from '@/lib/store'
import { App } from './app'
import './app.css'

start()
// The Content-Security-Policy allows no <style> elements.
createRoot(document.getElementById('root')!).render(
  <CSPProvider disableStyleElements>
    <TooltipProvider delay={350}>
      <Toaster>
        <App />
      </Toaster>
    </TooltipProvider>
  </CSPProvider>,
)
