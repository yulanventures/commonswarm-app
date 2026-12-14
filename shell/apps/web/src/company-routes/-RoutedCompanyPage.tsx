import { useNavigate } from "@tanstack/react-router";
import { CompanyPage, type CompanySurface } from "#company";

export function RoutedCompanyPage({ surface, linkedAgentId = null }: {
  readonly surface: CompanySurface;
  readonly linkedAgentId?: string | null;
}) {
  const navigate = useNavigate();
  return <CompanyPage surface={surface} linkedAgentId={linkedAgentId} navigate={(next) => void navigate({ to: `/company/${next}` })} />;
}
