import { index, type RouteConfig, route } from "@react-router/dev/routes";

export default [
	index("routes/home/route.tsx"),
	route("voting-app", "routes/voting-app/route.tsx"),
	route("ballot-check", "routes/ballot-check/route.tsx"),
	route("bulletins", "routes/bulletins/route.tsx"),
	route("deploy-contract", "routes/deploy-contract/route.tsx"),
	route("sell-vote", "routes/sell-vote/route.tsx"),
] satisfies RouteConfig;
