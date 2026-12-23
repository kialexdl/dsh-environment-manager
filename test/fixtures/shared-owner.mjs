// An attached view starts read-only. Each time the user takes the keyboard,
// use the latest revision and retain the ticket only in that view.
export async function takeControl(service,id) {
  const {controlEpoch}=await service.human('terminal.read',{id});
  const {controlToken}=await service.human('terminal.takeControl',{id,controlEpoch});
  return {id,controlToken};
}
