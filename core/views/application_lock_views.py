"""
Application Lock Settings
==========================

Admin-only toggle that blocks every non-admin, non-superuser user from
logging in (and logs out anyone already signed in) — intended for use
during company-wide closures such as the year-end holiday period.
"""

from django.shortcuts import render, redirect
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.core.exceptions import PermissionDenied

from core.models import ApplicationLock
from core.forms.application_lock_forms import ApplicationLockForm
from core.permissions import PermissionChecker


@login_required
def application_lock_settings(request):
    """
    View and toggle the system-wide application lock. Admin only.
    """
    checker = PermissionChecker(request.user)

    if not checker.is_admin():
        messages.error(request, 'Only administrators can manage the application lock.')
        raise PermissionDenied

    lock = ApplicationLock.get_solo()

    if request.method == 'POST':
        was_locked = lock.is_locked
        form = ApplicationLockForm(request.POST, instance=lock)
        if form.is_valid():
            lock = form.save(commit=False)
            lock.updated_by = request.user
            lock.save()
            if lock.is_locked and not was_locked:
                messages.success(request, 'Application locked. Only admins and superusers can now log in.')
            elif not lock.is_locked and was_locked:
                messages.success(request, 'Application unlocked. All users can now log in.')
            else:
                messages.success(request, 'Application lock settings updated.')
            return redirect('core:application_lock_settings')
        else:
            messages.error(request, 'Please correct the errors below.')
    else:
        form = ApplicationLockForm(instance=lock)

    context = {
        'page_title': 'Application Lock',
        'form': form,
        'lock': lock,
    }
    return render(request, 'settings/application_lock.html', context)
