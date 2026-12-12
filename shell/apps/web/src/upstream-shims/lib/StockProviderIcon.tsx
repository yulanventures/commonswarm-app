import { ProviderDriverKind } from "@stock/contracts";
import { ProviderInstanceIcon } from "~/components/chat/ProviderInstanceIcon";

export function StockProviderIcon({ kind, label, className }: {
  readonly kind: string;
  readonly label: string;
  readonly className?: string;
}) {
  return (
    <ProviderInstanceIcon
      driverKind={ProviderDriverKind.make(kind)}
      displayName={label}
      showBadge={false}
      badgeContent="none"
      size="compact"
      iconClassName={className ?? "size-3 shrink-0"}
    />
  );
}
