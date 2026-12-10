/**
 * Drop SSH environment variables inherited by a local terminal tab.
 *
 * A terminal opened from an SSH command can inherit SSH_CLIENT/SSH_CONNECTION
 * into its local child even though this process is attached to the desktop
 * terminal, not the SSH pty. Without SSH_TTY, loopback SSH endpoints, a TTY,
 * and a local display are the signature of that leak. Real SSH sessions carry
 * SSH_TTY (or non-loopback endpoints) and are left untouched.
 */
export function dropInheritedLoopbackSshEnv(
	env: NodeJS.ProcessEnv = process.env,
	isTTY: boolean = Boolean(process.stdin.isTTY),
): boolean {
	if (!isTTY || env.SSH_TTY || !(env.DISPLAY || env.WAYLAND_DISPLAY)) return false;
	if (!env.SSH_CLIENT && !env.SSH_CONNECTION) return false;

	const isLoopback = (host: string | undefined): boolean =>
		host !== undefined && /^(?:127\.0\.0\.1|::1|\[::1\]|localhost)$/i.test(host);
	const connection = env.SSH_CONNECTION?.trim().split(/\s+/);
	if (connection) {
		// SSH_CONNECTION is "client_ip client_port server_ip server_port".
		if (!isLoopback(connection[0]) || !isLoopback(connection[2])) return false;
	} else {
		const client = env.SSH_CLIENT?.trim().split(/\s+/);
		if (!isLoopback(client?.[0])) return false;
	}

	delete env.SSH_CLIENT;
	delete env.SSH_CONNECTION;
	return true;
}
