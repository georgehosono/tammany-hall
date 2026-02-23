import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import MockElection from "./mock-election";

vi.mock("vote-secure-js", () => ({
	default: vi.fn().mockResolvedValue(undefined),
}));

describe("MockElection", () => {
	it("renders a vote button for each candidate", () => {
		render(<MockElection />);
		expect(
			screen.getByRole("button", { name: /Candidate Alpha/i }),
		).toBeDefined();
		expect(
			screen.getByRole("button", { name: /Candidate Beta/i }),
		).toBeDefined();
		expect(
			screen.getByRole("button", { name: /Candidate Gamma/i }),
		).toBeDefined();
	});

	it("increments vote count for the chosen candidate", async () => {
		const user = userEvent.setup();
		render(<MockElection />);

		await user.click(screen.getByRole("button", { name: /Candidate Alpha/i }));

		expect(screen.getByText("1 votes")).toBeDefined();
	});

	it("increments total ballot count on each vote", async () => {
		const user = userEvent.setup();
		render(<MockElection />);

		await user.click(screen.getByRole("button", { name: /Candidate Alpha/i }));
		await user.click(screen.getByRole("button", { name: /Candidate Beta/i }));
		await user.click(screen.getByRole("button", { name: /Candidate Alpha/i }));

		expect(screen.getByText("3")).toBeDefined();
	});
});
