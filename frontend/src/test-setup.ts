import { configure } from "@testing-library/react";

// How long findBy… and waitFor wait. The default is one second.
configure({ asyncUtilTimeout: 5_000 });
