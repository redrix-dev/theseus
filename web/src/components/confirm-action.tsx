import { useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";

export function ConfirmAction({ title, description, action, onConfirm }: {
  title: string;
  description: string;
  action: string;
  onConfirm: () => void | Promise<void>;
}) {
  const [open, setOpen] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const cancel = useRef<HTMLButtonElement>(null);

  async function confirm() {
    setPending(true);
    setError("");
    try {
      await onConfirm();
      setOpen(false);
    } catch (err) {
      setError(String(err));
    } finally {
      setPending(false);
    }
  }

  return <Dialog open={open} onOpenChange={next => {
    if (pending) return;
    setError("");
    setOpen(next);
  }}>
    <DialogTrigger render={<Button variant="destructive" size="sm" />}>{action}</DialogTrigger>
    <DialogContent initialFocus={cancel} showCloseButton={false}>
      <DialogHeader>
        <DialogTitle>{title}</DialogTitle>
        <DialogDescription>{description}</DialogDescription>
      </DialogHeader>
      {error && <p className="err" role="alert">{error}</p>}
      <DialogFooter>
        <DialogClose render={<Button ref={cancel} variant="outline" disabled={pending} />}>Cancel</DialogClose>
        <Button variant="destructive" disabled={pending} onClick={confirm}>{pending ? "Deleting…" : action}</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}
