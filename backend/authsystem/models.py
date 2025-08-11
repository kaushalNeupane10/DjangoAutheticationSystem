from django.db import models
from django.conf import settings
from django.contrib.auth import get_user_model

User = get_user_model()

class UserProfile(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name="profile")
    mfa_enabled = models.BooleanField(default=False)
    mfa_secret = models.CharField(max_length=130, blank=True, null=True)

    def __str__(self):
      return f"profile({self.user.username})"
