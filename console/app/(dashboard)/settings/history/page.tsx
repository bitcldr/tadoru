import { Suspense } from "react"

import { Loading } from "@/components/feedback/states"
import { History } from "@/components/revisions/page"

// The static export needs a Suspense boundary around useSearchParams.
export default function HistoryPage() {
  return (
    <Suspense
      fallback={
        <div className="px-4 py-8 md:px-8">
          <Loading rows={6} className="h-12" />
        </div>
      }
    >
      <History />
    </Suspense>
  )
}
