import { index, type RouteConfig, route } from "@react-router/dev/routes";

export default [
	index("routes/home.tsx"),
	route("mock-election", "routes/mock-election.tsx"),
] satisfies RouteConfig;
