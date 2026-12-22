import { useMutation } from "@tanstack/react-query";

import { ApiError, signOut } from "../api/client";
import type { Person } from "../api/types";

/** Ends this visit and starts the next one: somebody signed in, or the sign-in form with a sentence above it. */
export type Become = (who: { person: Person } | { notice: string }) => void;

/** On a call whose 401 means "not signed in yet", not "signed out": the start's question and the sign-in itself. */
export const SIGN_IN_CALL: Record<string, unknown> = { signIn: true };

const SIGNED_OUT_HERE =
  "Signed out of this browser. Your other browsers stay signed in; changing your password signs them all out.";

/** Any answer of the server clears the cookies, so any answer ends the visit; only without one does the person stay. */
export function useSignOut(become: Become) {
  return useMutation({
    mutationFn: async () => {
      try {
        await signOut();
        return SIGNED_OUT_HERE;
      } catch (error) {
        if (error instanceof ApiError && error.status !== 0) {
          return error.message;
        }
        throw error;
      }
    },
    onSuccess: (notice) => become({ notice }),
  });
}
