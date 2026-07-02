from plyer import notification

notification.notify(
    title="SOC Test Alert",
    message="This is a test notification",
    timeout=10
)

print("Notification Sent")