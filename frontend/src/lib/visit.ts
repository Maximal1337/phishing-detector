import { useMutation } from "@tanstack/react-query";

import { ApiError, signOut } from "../api/client";
import type { Person } from "../api/types";

/** Ends this visit and starts the next one: somebody signed in, or the sign-in form with a sentence above it. */
export type Become = (who: { person: Person } | { notice: string }) => void;

/** On a call whose 401 means "not signed in yet", not "signed out": the start's question and the sign-in itself. */
export const SIGN_IN_CALL: Record<string, unknown> = { signIn: true };

const SIGNED_OUT_HERE =
  "Signed out of this browser. Your other browsers stay signed in; changing your password signs them all out.";

// How the API's answer begins when the browser is signed out, but Cognito couldn't end the session.
const COOKIES_GONE = "this browser is signed out";

/**
 * The visit ends only when the API says that the cookies are gone. Without an answer, or with another one (a load
 * balancer's error page, a refused request), they are still there, and the person stays and reads so.
 */
export function useSignOut(become: Become) {
  return useMutation({
    mutationFn: async () => {
      try {
        await signOut();
        return SIGNED_OUT_HERE;
      } catch (error) {
        if (error instanceof ApiError && error.message.startsWith(COOKIES_GONE)) {
          return error.message;
        }
        throw error;
      }
    },
    onSuccess: (notice) => become({ notice }),
  });
}
