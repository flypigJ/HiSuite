internal enum SharingEnd { Normal, Failed, BluetoothLost }

internal static class SharingCompletion
{
    internal static SharingEnd Classify(IReadOnlyDictionary<string, object?> report, bool ready, bool stopRequested)
    {
        // Forwarder cleanup succeeds even when the RFCOMM reader has already failed.
        if (stopRequested) return SharingEnd.Normal;
        if (!ready || report.GetValueOrDefault("phoneResult") is not (null or 0)) return SharingEnd.Failed;
        if (report.GetValueOrDefault("failureStage") is not "data-channel" ||
            report.GetValueOrDefault("failureReason") is nameof(OperationCanceledException) or nameof(TaskCanceledException))
            return SharingEnd.Normal;

        if (report.GetValueOrDefault("failureReason") is nameof(EndOfStreamException) &&
            report.GetValueOrDefault("internetSharingExitedCleanly") is true &&
            report.GetValueOrDefault("ownedGoStopped") is true &&
            !report.ContainsKey("firewallCleanupError"))
            return SharingEnd.BluetoothLost;

        return SharingEnd.Failed;
    }
}
