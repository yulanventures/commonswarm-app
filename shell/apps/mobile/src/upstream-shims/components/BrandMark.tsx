import React from "react";
import { CommonSwarmWordmark } from "./CommonSwarmWordmark.tsx";

export function BrandMark({
  size,
  compact,
  color,
}: {
  readonly size?: number;
  readonly compact?: boolean;
  readonly color?: string;
}) {
  return <CommonSwarmWordmark height={size ?? (compact ? 18 : 24)} color={color} />;
}

export default BrandMark;
