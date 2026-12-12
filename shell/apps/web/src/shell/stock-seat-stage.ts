/**
 * Which local agent thread is on stage, kept apart from which local registration is alive.
 *
 * Desktop holds one scoped registration for a local seat. Opening Settings or Usage takes the
 * thread off the stage but must not end that registration: Scheduled tasks and Providers read
 * the live local environment, and it has to be there the moment they open. The registration
 * ends when the person goes somewhere that is not theirs to keep it for: another seat, a
 * channel or direct message, another workspace or account, or signing out.
 *
 * Pure: the caller applies `release` and `register` to the Desktop bridge.
 */

export interface StockSeatRef {
  readonly seatId: string;
  readonly threadId: string;
}

export interface StockSeatStage<Seat extends StockSeatRef = StockSeatRef> {
  /** The seat whose registration is alive. */
  readonly live: Seat | null;
  /** The seat whose thread the stage shows. Navigation follows this and nothing else. */
  readonly staged: Seat | null;
}

export const EMPTY_STOCK_SEAT_STAGE: StockSeatStage<never> = Object.freeze({ live: null, staged: null });

export type StockSeatIntent<Seat extends StockSeatRef = StockSeatRef> =
  /** Open a seat's thread on the stage. */
  | { readonly kind: "open"; readonly seat: Seat }
  /** Settings or Usage: leave the stage, keep the registration. */
  | { readonly kind: "park" }
  /** A channel, a direct message, a company page, another workspace or account, or sign out. */
  | { readonly kind: "leave" }
  /** The seats this account may open here were read again. */
  | { readonly kind: "seats"; readonly seats: readonly StockSeatRef[] };

export interface StockSeatStep<Seat extends StockSeatRef = StockSeatRef> {
  readonly stage: StockSeatStage<Seat>;
  /** End the live registration. */
  readonly release: boolean;
  /** Register (or keep) this seat's registration. */
  readonly register: Seat | null;
}

export function sameStockSeat(a: StockSeatRef | null | undefined, b: StockSeatRef | null | undefined): boolean {
  return Boolean(a && b && a.seatId === b.seatId && a.threadId === b.threadId);
}

export function reduceStockSeatStage<Seat extends StockSeatRef>(
  stage: StockSeatStage<Seat>,
  intent: StockSeatIntent<Seat>,
): StockSeatStep<Seat> {
  switch (intent.kind) {
    case "open":
      return {
        stage: { live: intent.seat, staged: intent.seat },
        // Coming back to the seat that is still registered keeps its registration.
        release: stage.live !== null && !sameStockSeat(stage.live, intent.seat),
        register: intent.seat,
      };
    case "park":
      return { stage: { live: stage.live, staged: null }, release: false, register: null };
    case "leave":
      return { stage: { live: null, staged: null }, release: true, register: null };
    case "seats": {
      const live = stage.live;
      if (!live || intent.seats.some((seat) => sameStockSeat(seat, live))) {
        return { stage, release: false, register: null };
      }
      return { stage: { live: null, staged: null }, release: true, register: null };
    }
  }
}

/** Routes that keep the local registration alive while its thread is off the stage. */
export function routeKeepsStockRegistration(pathname: string): boolean {
  return pathname === "/usage" || pathname === "/settings" || pathname.startsWith("/settings/") ||
    isStockSourceControlRoute(pathname);
}

/** The local owner's pull request and issue pages, served by the live local registration. */
export function isStockSourceControlRoute(pathname: string): boolean {
  return pathname === "/pull-requests" || pathname.startsWith("/pull-requests/") ||
    pathname === "/issues" || pathname.startsWith("/issues/");
}
