export default function DocumentPages({ name }: {
  readonly html: string;
  readonly name: string;
  readonly output?: boolean;
  readonly estimatedOutputHeight?: number;
  readonly details?: string;
}) {
  return <p className="p-4 text-sm">Preview unavailable for {name}.</p>;
}
