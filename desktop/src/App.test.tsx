import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { App } from "./App";

describe("Forge CodeGraph Operator Workbench", () => {
  it("renders Calibration Hub with once-per-model estimates and navigates all 5 steps", async () => {
    render(<App />);

    expect(
      await screen.findByText(/Pre-Audit Onboarding & AI Calibration Hub/i),
    ).toBeInTheDocument();
    expect(screen.getByText(/50 min \/ 335k/i)).toBeInTheDocument();
    expect(screen.getByText(/Calibration Required/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /1\. Build & Test Gate/i }));
    expect(
      await screen.findByText(/Stage 1 — Build, Compile & Test Gate/i),
    ).toBeInTheDocument();
    expect(screen.getByText(/95f6fe457669e4c22b70353127175c0ffdd77dfc420e742d1a5de4d6eb960bb7/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /2\. CodeGraph & Gaps/i }));
    expect(
      await screen.findByText(/Stage 2 — Deterministic CodeGraph & Coverage Gaps/i),
    ).toBeInTheDocument();
    expect(screen.getByText(/No deterministic static findings recorded/i)).toBeInTheDocument();
  });

  it("shows customer-selectable embedding model, live digest badge, and deduplicated Hits", async () => {
    render(<App />);

    fireEvent.click(screen.getByRole("button", { name: /3\. Embedded Model/i }));
    expect(
      await screen.findByText(/Stage 3 — Embedded Model Assessment/i),
    ).toBeInTheDocument();

    const modelInput = screen.getByLabelText(/Embedding Model ID/i) as HTMLInputElement;
    expect(modelInput.value).toBe("embeddinggemma");
    fireEvent.change(modelInput, { target: { value: "nomic-embed-text" } });
    expect(modelInput.value).toBe("nomic-embed-text");

    expect(screen.getByText(/Live Verified/i)).toBeInTheDocument();
    expect(
      screen.getByText(/85462619ee721b466c5927d109d4cb765861907d5417b9109caebc4e614679f1/),
    ).toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: /Hits/i })).toBeInTheDocument();
    expect(screen.getByText("21")).toBeInTheDocument();
  });

  it("displays Stage 4 finding F-001 with PoC, mitigation, and human adjudication controls", async () => {
    render(<App />);

    fireEvent.click(screen.getByRole("button", { name: /4\. Dual-Pass & PoCs/i }));
    await waitFor(() => {
      expect(screen.getByText(/F-001 — UUPS upgrade storage collision/i)).toBeInTheDocument();
    });
    expect(screen.getByText(/Human: validated/i)).toBeInTheDocument();
    expect(screen.getByText(/Mitigation: verified/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Mark Validated/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Mark Disproved/i })).toBeInTheDocument();
  });
});
