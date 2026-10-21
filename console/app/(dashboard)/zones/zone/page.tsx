import { Suspense } from "react"

import { Loading } from "@/components/feedback/states"
import { ZonePage } from "@/components/zones/zone-page"

// The static export needs a Suspense boundary around useSearchParams.
export default function ZoneRoute() {
  return (
    <Suspense
      fallback={
        <div className="px-4 py-8 md:px-8">
          <Loading rows={6} className="h-10" />
        </div>
      }
    >
      <ZonePage />
    </Suspense>
  )
}
