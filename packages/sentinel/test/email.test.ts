import { describe, expect, it } from "vitest";
import { emailDomain, normalizeEmail, parseEmail } from "../src/util/email";

describe("parseEmail", () => {
  it("splits a plain address into lowercased local + domain", () => {
    expect(parseEmail("John.Doe@Example.COM")).toEqual({
      local: "john.doe",
      domain: "example.com",
    });
  });

  it("trims surrounding whitespace", () => {
    expect(parseEmail("  user@example.com  ")).toEqual({
      local: "user",
      domain: "example.com",
    });
  });

  it("folds googlemail.com to gmail.com", () => {
    expect(parseEmail("a@googlemail.com")?.domain).toBe("gmail.com");
  });

  it("returns null for malformed input", () => {
    expect(parseEmail("no-at-sign")).toBeNull();
    expect(parseEmail("@example.com")).toBeNull();
    expect(parseEmail("user@")).toBeNull();
    expect(parseEmail("a@b@c.com")).toBeNull();
    expect(parseEmail("")).toBeNull();
  });
});

describe("normalizeEmail", () => {
  it("lowercases and trims any address", () => {
    expect(normalizeEmail("  USER@Example.com ")).toBe("user@example.com");
  });

  it("strips dots from the gmail local-part", () => {
    expect(normalizeEmail("john.doe@gmail.com")).toBe("johndoe@gmail.com");
  });

  it("strips +tags from the gmail local-part", () => {
    expect(normalizeEmail("john+netflix@gmail.com")).toBe("john@gmail.com");
  });

  it("collapses dots, +tags, and the googlemail alias together", () => {
    expect(normalizeEmail("John.Doe+netflix@googlemail.com")).toBe(
      "johndoe@gmail.com",
    );
  });

  it("preserves dots and +tags for non-gmail providers", () => {
    expect(normalizeEmail("john.doe+tag@fastmail.com")).toBe(
      "john.doe+tag@fastmail.com",
    );
  });

  it("collapses two gmail spellings of the same mailbox onto one key", () => {
    expect(normalizeEmail("J.O.H.N+a@gmail.com")).toBe(
      normalizeEmail("john+b@googlemail.com"),
    );
  });

  it("returns a deterministic lowercased key for unparseable input", () => {
    expect(normalizeEmail("  NOT-AN-EMAIL ")).toBe("not-an-email");
  });
});

describe("emailDomain", () => {
  it("extracts the lowercased, folded domain", () => {
    expect(emailDomain("User@GoogleMail.com")).toBe("gmail.com");
  });

  it("returns null when the input is not an email", () => {
    expect(emailDomain("nope")).toBeNull();
  });
});
