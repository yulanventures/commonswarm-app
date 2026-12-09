import { useNavigate } from "@tanstack/react-router";
import { CompanyPage, type CompanySurface } from "#company";

export function RoutedCompanyPage({ surface }: { readonly surface: CompanySurface }) {
  const navigate = useNavigate();
  return <CompanyPage surface={surface} navigate={(next) => void navigate({ to: `/company/${next}` })} />;
}
