import "./net-coffee.css";

export function NetCoffeeRoute() {
	return (
		<iframe
			className="net-coffee-frame"
			title="Network"
			sandbox="allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox"
			src="/net-coffee/"
		/>
	);
}
