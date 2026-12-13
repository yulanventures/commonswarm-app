// Keep GoTrue test doubles consistent across hosts. The client state travels in redirect_to.
export function testAuthorizeBuilder(apiUrl: string) {
  return (input: { provider: string; redirectTo: string; codeChallenge: string; state: string }): string => {
    const redirect = new URL(input.redirectTo);
    redirect.searchParams.set("state", input.state);
    const url = new URL("/auth/v1/authorize", apiUrl);
    url.searchParams.set("provider", input.provider);
    url.searchParams.set("redirect_to", redirect.toString());
    url.searchParams.set("code_challenge", input.codeChallenge);
    url.searchParams.set("code_challenge_method", "s256");
    return url.toString();
  };
}

export function testOAuthRedirect(authorizeUrl: string | URL): URL {
  return new URL(new URL(authorizeUrl).searchParams.get("redirect_to")!);
}
