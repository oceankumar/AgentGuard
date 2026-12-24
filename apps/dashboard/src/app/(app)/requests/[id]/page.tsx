"use client";

import { use } from "react";
import { PageHeader, Panel } from "@/components/common";
import { RequestDetail } from "@/components/request-detail";

export default function RequestPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  return <><PageHeader title="Request" /><Panel className="max-w-4xl"><RequestDetail id={id} /></Panel></>;
}
