import { index, type RouteConfig, route } from "@react-router/dev/routes";

export default [
	index("routes/home.tsx"),
	route("election", "routes/election.tsx"),
] satisfies RouteConfig;
