import io
import base64
import datetime
import jwt

import pyotp
import qrcode
from django.conf import settings
from django.contrib.auth import authenticate, get_user_model
from django.utils.http import urlsafe_base64_encode, urlsafe_base64_decode
from django.utils.encoding import force_bytes, force_str

from rest_framework.views import APIView
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework import status

from rest_framework_simplejwt.tokens import RefreshToken
from django.contrib.auth.tokens import PasswordResetTokenGenerator

from .serializers import RegisterSerializer
from .models import UserProfile


User = get_user_model()


class RegisterView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = RegisterSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        new_user = serializer.save()

        refresh_token = RefreshToken.for_user(new_user)

        return Response({
            "id": new_user.id,
            "username": new_user.username,
            "access": str(refresh_token.access_token),
            "refresh": str(refresh_token)
        }, status=status.HTTP_201_CREATED)


class LoginView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        username_or_email = request.data.get('username') or request.data.get('email')
        password = request.data.get('password')

        user = authenticate(request, username=username_or_email, password=password)

        if not user:
            return Response({"detail": "Invalid credentials"}, status=status.HTTP_400_BAD_REQUEST)

        profile = getattr(user, "profile", None)

        if profile and profile.mfa_enabled:
            mfa_payload = {
                "user_id": user.id,
                "type": "mfa",
                "exp": datetime.datetime.utcnow() + datetime.timedelta(minutes=5)
            }
            mfa_token = jwt.encode(mfa_payload, settings.SECRET_KEY, algorithm="HS256")
            return Response({"mfa_required": True, "mfa_token": mfa_token})

        else:
            refresh_token = RefreshToken.for_user(user)
            return Response({
                "mfa_required": False,
                "access": str(refresh_token.access_token),
                "refresh": str(refresh_token)
            })


class MFASetupView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        user = request.user
        profile = user.profile

        if profile.mfa_enabled and profile.mfa_secret:
            return Response({"detail": "MFA already enabled."})

        # Generate new MFA secret and save to profile
        secret_key = pyotp.random_base32()
        profile.mfa_secret = secret_key
        profile.save()

        totp = pyotp.TOTP(secret_key)
        issuer_name = "DjangoAuthSystem"  
        account_name = user.email or user.username
        provisioning_url = totp.provisioning_uri(name=account_name, issuer_name=issuer_name)

        # Create QR code image 
        qr_image = qrcode.make(provisioning_url)
        buffer = io.BytesIO()
        qr_image.save(buffer, format='PNG')
        qr_base64 = base64.b64encode(buffer.getvalue()).decode()

        return Response({
            "otpauth_url": provisioning_url,
            "qr_code": "data:image/png;base64," + qr_base64
        })


class MFAVerifyView(APIView):
    """
    Used for two purposes:
    1) During MFA setup: user is authenticated and submits a code to enable MFA.
    2) During login: user submits MFA token and code to complete login.
    """
    permission_classes = [AllowAny]

    def post(self, request):
        code = request.data.get('code')
        if not code:
            return Response({"detail": "Code required"}, status=status.HTTP_400_BAD_REQUEST)

        mfa_token = request.data.get('mfa_token')

        if mfa_token:
            # Login flow verification
            try:
                payload = jwt.decode(mfa_token, settings.SECRET_KEY, algorithms=["HS256"])
                if payload.get("type") != "mfa":
                    raise jwt.InvalidTokenError
            except jwt.ExpiredSignatureError:
                return Response({"detail": "MFA token expired"}, status=status.HTTP_400_BAD_REQUEST)
            except Exception:
                return Response({"detail": "Invalid MFA token"}, status=status.HTTP_400_BAD_REQUEST)

            user_id = payload.get("user_id")

            try:
                user = User.objects.get(id=user_id)
            except User.DoesNotExist:
                return Response({"detail": "Invalid user"}, status=status.HTTP_400_BAD_REQUEST)

            secret = user.profile.mfa_secret
            if not secret:
                return Response({"detail": "MFA not configured"}, status=status.HTTP_400_BAD_REQUEST)

            totp = pyotp.TOTP(secret)
            if totp.verify(code):
                refresh_token = RefreshToken.for_user(user)
                return Response({
                    "access": str(refresh_token.access_token),
                    "refresh": str(refresh_token)
                })
            else:
                return Response({"detail": "Invalid code"}, status=status.HTTP_400_BAD_REQUEST)

        else:
            # Setup flow verification
            if not request.user or not request.user.is_authenticated:
                return Response({"detail": "Authentication required"}, status=status.HTTP_401_UNAUTHORIZED)

            user = request.user
            secret = user.profile.mfa_secret
            if not secret:
                return Response({"detail": "No secret found. Call mfa/setup first."}, status=status.HTTP_400_BAD_REQUEST)

            totp = pyotp.TOTP(secret)
            if totp.verify(code):
                user.profile.mfa_enabled = True
                user.profile.save()
                return Response({"detail": "MFA enabled"})
            else:
                return Response({"detail": "Invalid code"}, status=status.HTTP_400_BAD_REQUEST)


class DashboardView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        user = request.user
        return Response({
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "mfa_enabled": user.profile.mfa_enabled
        })


class LogoutView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        refresh_token = request.data.get('refresh')
        if not refresh_token:
            return Response({"detail": "Refresh token required"}, status=status.HTTP_400_BAD_REQUEST)

        try:
            token = RefreshToken(refresh_token)
            token.blacklist()
        except Exception:
            return Response({"detail": "Token invalid or already blacklisted"}, status=status.HTTP_400_BAD_REQUEST)

        return Response({"detail": "Logged out"})


class PasswordResetRequestView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        email = request.data.get("email")
        if not email:
            return Response({"detail": "Email required"}, status=status.HTTP_400_BAD_REQUEST)

        try:
            user = User.objects.get(email=email)
        except User.DoesNotExist:
            return Response({"detail": "If an account exists you will receive an email"}, status=status.HTTP_200_OK)

        token_generator = PasswordResetTokenGenerator()
        token = token_generator.make_token(user)
        uid_encoded = urlsafe_base64_encode(force_bytes(user.pk))

        reset_link = f"https://your-frontend.example.com/reset-password?uid={uid_encoded}&token={token}"

        # In production, send reset_link by email. Here just return it.
        return Response({
            "detail": "Password reset link generated",
            "reset_link": reset_link
        })


class PasswordResetConfirmView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        uid = request.data.get("uid")
        token = request.data.get("token")
        new_password = request.data.get("new_password")

        if not (uid and token and new_password):
            return Response({"detail": "uid, token and new_password required"}, status=status.HTTP_400_BAD_REQUEST)

        try:
            uid_decoded = force_str(urlsafe_base64_decode(uid))
            user = User.objects.get(pk=uid_decoded)
        except Exception:
            return Response({"detail": "Invalid uid"}, status=status.HTTP_400_BAD_REQUEST)

        token_generator = PasswordResetTokenGenerator()

        if not token_generator.check_token(user, token):
            return Response({"detail": "Invalid or expired token"}, status=status.HTTP_400_BAD_REQUEST)

        user.set_password(new_password)
        user.save()

        return Response({"detail": "Password reset successful"})
