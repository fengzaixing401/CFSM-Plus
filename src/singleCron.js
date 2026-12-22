// Use the scheduled instant, not arrival time: a delayed tick still owns its hour.
export function singleCron(scheduled) {
  return async (event, env, ctx) => {
    if (event.cron === '*/1 * * * *' && new Date(event.scheduledTime).getUTCMinutes() === 0) {
      ctx.waitUntil(scheduled({ cron: '0 * * * *', scheduledTime: event.scheduledTime }, env, ctx));
    }
    await scheduled(event, env, ctx);
  };
}
