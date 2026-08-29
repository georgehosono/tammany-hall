import { Check, ClipboardCopy } from "lucide-react";
import { useState } from "react";

/** A small "copy to clipboard" icon button with brief "copied" feedback.
 * Shared by any page that displays a tracker/key/ciphertext value someone
 * would want to copy verbatim. The icon swaps to a check on success -- same
 * footprint, so the surrounding value box never reflows. */
export function CopyButton({
	value,
	title = "Copy",
}: {
	value: string;
	title?: string;
}) {
	const [copied, setCopied] = useState(false);
	const onClick = async () => {
		await navigator.clipboard.writeText(value);
		setCopied(true);
		setTimeout(() => setCopied(false), 1500);
	};
	return (
		<button
			type="button"
			onClick={onClick}
			title={copied ? "Copied" : title}
			aria-label={copied ? "Copied" : title}
			className="ml-1 shrink-0 text-muted-foreground transition-colors hover:text-foreground"
		>
			{copied ? (
				<Check className="inline h-3.5 w-3.5 text-primary" />
			) : (
				<ClipboardCopy className="inline h-3.5 w-3.5" />
			)}
		</button>
	);
}
