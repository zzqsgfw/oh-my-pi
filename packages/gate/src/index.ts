/**
 * @oh-my-pi/omp-gate — shared contracts for the local OMP egress gate.
 *
 * The package root exposes only the pure shared model. Host modules
 * (`./host/*`) and container modules (`./container/*`) stay subpath imports so
 * an SDK or host bundle never pulls the proxy implementation by accident.
 */
export * from "./shared/interfaces";
export * from "./shared/paths";
export * from "./shared/types";
